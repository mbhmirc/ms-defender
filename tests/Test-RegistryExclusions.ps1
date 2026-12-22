#Requires -Version 5.1
# The registry step of exclusion discovery, run from defender.ps1 with fake
# registry reads. No live Defender setting is read or changed.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../defender-report-lib.ps1')
foreach ($name in 'Configuration','Diagnostics') { . (Join-Path $PSScriptRoot "../analysis/$name.ps1") }
$checks=0
function Confirm-Discovery([bool]$Pass,[string]$Label) {
    if (-not $Pass) { throw "Registry exclusion discovery failed for $Label" }
    $script:checks++
}
$path=(Resolve-Path (Join-Path $PSScriptRoot '../defender.ps1')).ProviderPath
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$errors)
if ($errors) { throw 'defender.ps1 does not parse.' }
$blocks=@($ast.FindAll({ param($n) $n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Extent.Text -match "^if \(.exclusionSource -eq 'none'\) \{\s+Write-Info .Trying direct registry read" },$true))
Confirm-Discovery ($blocks.Count -eq 1) 'one registry discovery step'
$allowed='Get-ItemProperty','Where-Object','ForEach-Object','Select-Object','Normalize-Extension','Write-Info','Write-OK','Write-Warn'
$used=@($blocks[0].FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
Confirm-Discovery (@($used | Where-Object { $_ -notin $allowed }).Count -eq 0) 'the step uses only fakes and pure helpers'
$step=[scriptblock]::Create($blocks[0].Extent.Text)
function Write-Info($Text) {}
function Write-OK($Text) {}
function Write-Warn($Text) { $script:warnings+=$Text }
# A string array is a key with those values. Missing keys and denied reads fail
# in the same way as the real cmdlet.
function Get-ItemProperty {
    [CmdletBinding()] param([Parameter(Position=0)][string]$Path)
    $store=if ($Path -match '\\Policies\\') {'GP'} else {'Local'}
    $value=$script:keys[$store+'/'+($Path -split '\\')[-1]]
    if ($null -eq $value) {
        $cause=[Management.Automation.ItemNotFoundException]::new('Missing key.')
        $PSCmdlet.WriteError([Management.Automation.ErrorRecord]::new($cause,'PathNotFound','ObjectNotFound',$Path));return
    }
    if ($value -is [string]) {
        $cause=[Security.SecurityException]::new('Access denied.')
        $PSCmdlet.WriteError([Management.Automation.ErrorRecord]::new($cause,'Denied','PermissionDenied',$Path));return
    }
    if (-not $value.Count) { return }
    $row=[ordered]@{}
    foreach ($name in $value) { $row[$name]=0 }
    foreach ($name in 'PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') { $row[$name]='x' }
    [pscustomobject]$row
}
function Invoke-Discovery($Keys) {
    $script:keys=$Keys
    $script:warnings=@()
    $exclusionSource='none'
    $discoveryEvidence=[ordered]@{}
    $discoveredExcl=[ordered]@{Paths=@();Processes=@();Extensions=@()}
    . $step
    Get-DefenderExclusionDiscovery $exclusionSource $discoveredExcl $null $null $discoveryEvidence
}
$r=Invoke-Discovery @{'GP/Paths'=@('D:\Example\out')}
Confirm-Discovery ($r.Source -eq 'GroupPolicy-Registry' -and ($r.Paths -join '|') -ceq 'D:\Example\out') 'a policy that defines only paths'
Confirm-Discovery (-not @($r.Processes).Count -and -not @($r.Extensions).Count) 'missing keys are empty lists'
Confirm-Discovery ($r.Evidence.RegistryLists['GroupPolicy-Registry'].Processes -eq 'Missing' -and $r.Evidence.RegistryLists['GroupPolicy-Registry'].Paths -eq 'Reported') 'per-list coverage'
$r=Invoke-Discovery @{'GP/Extensions'=@('.LOG','log','.tmp')}
Confirm-Discovery ($r.Source -eq 'GroupPolicy-Registry' -and ($r.Extensions -join '|') -ceq 'log|tmp') 'extensions stay normalised and distinct'
$r=Invoke-Discovery @{'Local/Paths'=@();'Local/Processes'=@('build.exe');'GP/Paths'=@('D:\Other')}
Confirm-Discovery ($r.Source -eq 'Registry' -and ($r.Processes -join '|') -ceq 'build.exe' -and -not @($r.Paths).Count) 'local store wins and an empty key is an empty list'
Confirm-Discovery ($r.Evidence.RegistryLists.Registry.Paths -eq 'Empty' -and $r.Evidence.RegistryLists.Registry.Extensions -eq 'Missing') 'empty and missing keys are distinct'
$r=Invoke-Discovery @{'Local/Paths'=@('D:\Example\out');'Local/Processes'='denied';'Local/Extensions'=@('log')}
Confirm-Discovery ($r.Source -eq 'Registry' -and @($r.Paths).Count -eq 1 -and @($r.Extensions).Count -eq 1) 'a denied list keeps the others'
Confirm-Discovery ($null -eq $r.Processes -and $null -eq $r.ListSources.Processes -and $r.Evidence.RegistryLists.Registry.Processes -eq 'Unreadable' -and ($warnings -join ' ') -match 'Processes') 'a denied list is unknown, not empty'
$r=Invoke-Discovery @{'Local/Paths'='denied';'Local/Processes'='denied';'Local/Extensions'='denied'}
Confirm-Discovery ($r.Source -eq 'none' -and ($warnings -join ' ') -match 'inaccessible') 'no readable list keeps the later fallback'
$r=Invoke-Discovery @{'Local/Paths'=@();'Local/Processes'=@();'Local/Extensions'=@()}
Confirm-Discovery ($r.Source -eq 'none' -and ($warnings -join ' ') -match 'exist but are empty') 'empty keys keep the later fallback'
Write-Host "[PASS] $checks registry exclusion discovery checks."
