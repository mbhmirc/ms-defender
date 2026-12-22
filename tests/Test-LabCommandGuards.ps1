#Requires -Version 5.1
# Lab commands that change Defender exclusions must document it, honour -WhatIf
# and ask for confirmation. The inner script call is replaced in the module, so
# nothing starts a child process, a recording or an exclusion change.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $repo 'MSDefender\MSDefender.psd1'
$checks = 0
function Confirm-Guard([bool]$Pass, [string]$Case) {
    if (-not $Pass) { throw "Lab command guard check failed: $Case" }
    $script:checks++
}

# Replaces the module's script runner with a recorder in the given module.
$mockScript = {
    $script:LabGuardCalls = New-Object System.Collections.Generic.List[object]
    function script:Invoke-MsDefenderScript {
        param([string]$ScriptPath, [hashtable]$Parameters = @{})
        $script:LabGuardCalls.Add([PSCustomObject]@{ ScriptPath = $ScriptPath; Parameters = $Parameters.Clone() })
    }
}

$labCommands = @(
    @{ Name = 'Test-MsDefenderPerformanceAudit'; Script = 'defender-test.ps1' },
    @{ Name = 'Invoke-MsDefenderValidationLoop'; Script = 'defender-validation-loop.ps1' }
)

$module = Import-Module $manifest -Force -PassThru
try {
    foreach ($lab in $labCommands) {
        $name = $lab.Name
        $command = Get-Command $name -Module MSDefender
        $binding = @($command.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] })
        Confirm-Guard ($binding.Count -eq 1 -and $binding[0].SupportsShouldProcess) "$name supports ShouldProcess"
        Confirm-Guard ($binding.Count -eq 1 -and $binding[0].ConfirmImpact -eq [System.Management.Automation.ConfirmImpact]::High) "$name has high confirm impact"
        Confirm-Guard ($command.Parameters.ContainsKey('WhatIf') -and $command.Parameters.ContainsKey('Confirm')) "$name exposes -WhatIf and -Confirm"

        $help = Get-Help $name -Full
        $text = (($help.Synopsis, ($help.description | Out-String)) -join ' ')
        Confirm-Guard ($text -match 'exclusion') "$name help says it changes Defender exclusions"
        Confirm-Guard ($text -match 'lab') "$name help says it is for a lab only"
        Confirm-Guard (@($help.examples.example).Count -ge 1) "$name help has an example"

        & $module $mockScript
        $null = & $name -WhatIf -RecordingSeconds 30
        $calls = @(& $module { $script:LabGuardCalls })
        Confirm-Guard ($calls.Count -eq 0) "$name -WhatIf runs nothing"

        & $module $mockScript
        $null = & $name -Confirm:$false -RecordingSeconds 30
        $calls = @(& $module { $script:LabGuardCalls })
        Confirm-Guard ($calls.Count -eq 1) "$name -Confirm:`$false runs the script once"
        if ($calls.Count -eq 1) {
            Confirm-Guard ((Split-Path -Leaf $calls[0].ScriptPath) -eq $lab.Script) "$name starts $($lab.Script)"
            $keys = @($calls[0].Parameters.Keys)
            Confirm-Guard ($keys -notcontains 'Confirm' -and $keys -notcontains 'WhatIf') "$name does not pass -Confirm or -WhatIf to the script"
            Confirm-Guard ($calls[0].Parameters['RecordingSeconds'] -eq 30) "$name passes its own parameters"
        }
    }
}
finally {
    Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
}

# Without -Confirm:$false the command must ask first. A runspace without a host
# cannot answer a prompt, so the request surfaces as an error and nothing runs.
foreach ($lab in $labCommands) {
    $name = $lab.Name
    $ps = [PowerShell]::Create()
    try {
        $null = $ps.AddScript({
            param($Manifest, $Name, $Mock)
            $ErrorActionPreference = 'Stop'
            $module = Import-Module $Manifest -Force -PassThru
            & $module ([scriptblock]::Create($Mock))
            $failure = $null
            try { $null = & $Name -RecordingSeconds 30 } catch { $failure = $_.Exception }
            [PSCustomObject]@{
                Calls   = @(& $module { $script:LabGuardCalls }).Count
                Failure = $(if ($failure) { $failure.GetType().FullName + ': ' + $failure.Message } else { '' })
            }
        }).AddArgument($manifest).AddArgument($name).AddArgument($mockScript.ToString())
        $result = @($ps.Invoke())
        Confirm-Guard ($result.Count -eq 1) "$name default run returns a result ($(@($ps.Streams.Error) -join '; '))"
        Confirm-Guard ($result[0].Calls -eq 0) "$name default run does not start the script before confirmation"
        Confirm-Guard ($result[0].Failure -match 'request confirmation') "$name default run asks for confirmation ($($result[0].Failure))"
    }
    finally { $ps.Dispose() }
}

# Audit commands only change exclusions with -ValidateExclusions. They honour
# -WhatIf, run without a prompt by default and ask first when that switch is set.
$auditCommands = @(
    @{ Name = 'Invoke-MsDefenderPerformanceAudit'; Script = 'defender.ps1' },
    @{ Name = 'Invoke-MsDefenderSingleRun'; Script = 'defender-single-run.ps1' }
)

$module = Import-Module $manifest -Force -PassThru
try {
    foreach ($audit in $auditCommands) {
        $name = $audit.Name
        $command = Get-Command $name -Module MSDefender
        $binding = @($command.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] })
        Confirm-Guard ($binding.Count -eq 1 -and $binding[0].SupportsShouldProcess) "$name supports ShouldProcess"
        Confirm-Guard ($binding.Count -eq 1 -and $binding[0].ConfirmImpact -ne [System.Management.Automation.ConfirmImpact]::High) "$name does not prompt for a standard audit"

        foreach ($validate in @($false, $true)) {
            & $module $mockScript
            $null = & $name -WhatIf -RecordingSeconds 30 -ValidateExclusions:$validate
            $calls = @(& $module { $script:LabGuardCalls })
            Confirm-Guard ($calls.Count -eq 0) "$name -WhatIf (ValidateExclusions=$validate) runs nothing"
        }

        & $module $mockScript
        $null = & $name -ValidateExclusions -Confirm:$false -RecordingSeconds 30
        $calls = @(& $module { $script:LabGuardCalls })
        Confirm-Guard ($calls.Count -eq 1) "$name -ValidateExclusions -Confirm:`$false runs the script once"
        if ($calls.Count -eq 1) {
            Confirm-Guard ((Split-Path -Leaf $calls[0].ScriptPath) -eq $audit.Script) "$name starts $($audit.Script)"
            $keys = @($calls[0].Parameters.Keys)
            Confirm-Guard ($keys -notcontains 'Confirm' -and $keys -notcontains 'WhatIf') "$name does not pass -Confirm or -WhatIf to the script"
            Confirm-Guard ([bool]$calls[0].Parameters['ValidateExclusions']) "$name passes -ValidateExclusions"
        }
    }
}
finally {
    Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
}

foreach ($audit in $auditCommands) {
    $name = $audit.Name
    foreach ($validate in @($false, $true)) {
        $ps = [PowerShell]::Create()
        try {
            $null = $ps.AddScript({
                param($Manifest, $Name, $Mock, $Validate)
                $ErrorActionPreference = 'Stop'
                $module = Import-Module $Manifest -Force -PassThru
                & $module ([scriptblock]::Create($Mock))
                $failure = $null
                try { $null = & $Name -RecordingSeconds 30 -ValidateExclusions:$Validate } catch { $failure = $_.Exception }
                [PSCustomObject]@{
                    Calls   = @(& $module { $script:LabGuardCalls }).Count
                    Failure = $(if ($failure) { $failure.GetType().FullName + ': ' + $failure.Message } else { '' })
                }
            }).AddArgument($manifest).AddArgument($name).AddArgument($mockScript.ToString()).AddArgument($validate)
            $result = @($ps.Invoke())
            Confirm-Guard ($result.Count -eq 1) "$name default run (ValidateExclusions=$validate) returns a result ($(@($ps.Streams.Error) -join '; '))"
            if ($validate) {
                Confirm-Guard ($result[0].Calls -eq 0) "$name -ValidateExclusions does not start the script before confirmation"
                Confirm-Guard ($result[0].Failure -ne '') "$name -ValidateExclusions asks for confirmation ($($result[0].Failure))"
            }
            else {
                Confirm-Guard ($result[0].Failure -eq '') "$name standard run does not ask ($($result[0].Failure))"
                Confirm-Guard ($result[0].Calls -eq 1) "$name standard run starts the script without a prompt"
            }
        }
        finally { $ps.Dispose() }
    }
}

# Project instructions and the validation guide name the lab module commands.
foreach ($doc in @('AGENTS.md', 'docs\windows-validation.md')) {
    $docText = [System.IO.File]::ReadAllText((Join-Path $repo $doc))
    foreach ($lab in $labCommands) {
        Confirm-Guard ($docText.Contains($lab.Name)) "$doc names $($lab.Name)"
    }
}

# The live CAB check replaces Defender's support CAB, so it needs an explicit
# switch before any other statement. Only its parsed first statement runs here.
$cabCheck = Join-Path $repo 'tests\Test-CabStructure.ps1'
$cabErrors = $null
$cabTree = [System.Management.Automation.Language.Parser]::ParseFile($cabCheck, [ref]$null, [ref]$cabErrors)
Confirm-Guard (@($cabErrors).Count -eq 0) 'Test-CabStructure.ps1 parses'
$cabSwitch = @($cabTree.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'ReplaceSupportCab' })
Confirm-Guard ($cabSwitch.Count -eq 1 -and $cabSwitch[0].StaticType -eq [switch] -and $null -eq $cabSwitch[0].DefaultValue) 'Test-CabStructure.ps1 has an opt-in switch that is off by default'
$firstStep = $cabTree.EndBlock.Statements[0]
$firstCommands = @($firstStep.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
Confirm-Guard ($firstStep -is [System.Management.Automation.Language.IfStatementAst] -and $firstCommands.Count -eq 0) 'Test-CabStructure.ps1 checks the switch first and calls nothing'
$guardOnly = [scriptblock]::Create('param([switch]$ReplaceSupportCab)' + "`n" + $firstStep.Extent.Text)
$refusal = $null
try { & $guardOnly } catch { $refusal = $_.Exception.Message }
Confirm-Guard ($refusal -match '-ReplaceSupportCab' -and $refusal -match 'MpSupportFiles\.cab') 'Test-CabStructure.ps1 refuses without the switch and says why'
& $guardOnly -ReplaceSupportCab
$guide = [System.IO.File]::ReadAllText((Join-Path $repo 'docs\windows-validation.md'))
Confirm-Guard ($guide.Contains('Test-CabStructure.ps1 -ReplaceSupportCab')) 'the validation guide documents the CAB check'

Write-Host "[PASS] $checks lab command guard checks."
