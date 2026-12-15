#Requires -Version 5.1
# Parses the module and its entry scripts. Nothing is imported or run.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
# Intentional differences between a module shim and the script it starts.
$exceptions=@{
    'Invoke-MsDefenderValidationLoop/NoOpenReport'='The loop always runs the harness with this switch, so the shim drops it.'
    'Invoke-MsDefenderValidationLoop/NoAutoClose'='The loop always runs the harness with this switch, so the shim drops it.'
    'Invoke-MsDefenderSyntheticWorkload/PassThru'='The shim runs the script in a child process, which cannot pass objects back.'
}
$checks=0
function Confirm-Parity([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Module parity check failed for $Case"}
    $script:checks++
}
function Read-Ast([string]$Path) {
    $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$null,[ref]$errors)
    if ($errors) {throw "Cannot parse $Path"}
    $ast
}
function Find-Ast($Ast,[type]$Type,[bool]$Nested=$true) {
    @($Ast.FindAll({param($n) $n -is $Type}.GetNewClosure(),$Nested))
}
function Get-ParameterShape($Parameter) {
    $type='System.Object'; $set=''; $range=''; $mandatory=$false
    foreach ($attr in $Parameter.Attributes) {
        $name=$attr.TypeName.Name -replace 'Attribute$',''
        if ($attr -is [Management.Automation.Language.TypeConstraintAst]) {
            $reflected=$attr.TypeName.GetReflectionType()
            $type=if ($reflected) {$reflected.FullName} else {$attr.TypeName.FullName}
        }
        elseif ($name -eq 'ValidateSet') {$set=@($attr.PositionalArguments | ForEach-Object {[string]$_.SafeGetValue()}) -join '|'}
        elseif ($name -eq 'ValidateRange') {$range=@($attr.PositionalArguments | ForEach-Object {[string]$_.SafeGetValue()}) -join '..'}
        elseif ($name -eq 'Parameter') {
            foreach ($named in $attr.NamedArguments) {
                if ($named.ArgumentName -eq 'Mandatory') {$mandatory=$named.ExpressionOmitted -or [bool]$named.Argument.SafeGetValue()}
            }
        }
    }
    "[$type] set($set) range($range) mandatory($mandatory)"
}
function Get-Parameters($ParamBlock) {
    $map=[ordered]@{}
    if ($ParamBlock) {foreach ($p in $ParamBlock.Parameters) {$map[$p.Name.VariablePath.UserPath]=Get-ParameterShape $p}}
    $map
}
function Get-ParityProblem([string]$Root,[hashtable]$Allowed) {
    $problems=New-Object Collections.Generic.List[string]
    $moduleDir=Join-Path $Root 'MSDefender'
    # Manifest and Export-ModuleMember lists.
    $manifestAst=Read-Ast (Join-Path $moduleDir 'MSDefender.psd1')
    $pair=@((Find-Ast $manifestAst ([Management.Automation.Language.HashtableAst]))[0].KeyValuePairs |
        Where-Object {$_.Item1.SafeGetValue() -eq 'FunctionsToExport'})
    $manifest=@(if ($pair.Count) {Find-Ast $pair[0].Item2 ([Management.Automation.Language.StringConstantExpressionAst]) | ForEach-Object {$_.Value}})
    $moduleAst=Read-Ast (Join-Path $moduleDir 'MSDefender.psm1')
    $commands=Find-Ast $moduleAst ([Management.Automation.Language.CommandAst])
    $export=@()
    foreach ($command in @($commands | Where-Object {$_.GetCommandName() -eq 'Export-ModuleMember'})) {
        $switches=@($command.CommandElements | Where-Object {$_ -is [Management.Automation.Language.CommandParameterAst]} | ForEach-Object {$_.ParameterName})
        if (($switches -join ',') -ne 'Function') {$problems.Add("Export-ModuleMember uses parameters '$($switches -join ',')', expected only -Function"); continue}
        $export+=@($command.CommandElements | Select-Object -Skip 1 | ForEach-Object {Find-Ast $_ ([Management.Automation.Language.StringConstantExpressionAst])} | ForEach-Object {$_.Value})
    }
    foreach ($list in @(@('manifest',$manifest),@('psm1',$export))) {
        foreach ($group in @($list[1] | Group-Object | Where-Object {$_.Count -gt 1})) {$problems.Add("$($list[0]) lists $($group.Name) more than once")}
    }
    foreach ($name in $manifest) {if ($export -notcontains $name) {$problems.Add("$name is in FunctionsToExport but not Export-ModuleMember")}}
    foreach ($name in $export) {if ($manifest -notcontains $name) {$problems.Add("$name is in Export-ModuleMember but not FunctionsToExport")}}
    # Entry scripts named in $script:EntryScripts.
    $entries=@{}
    foreach ($assign in @(Find-Ast $moduleAst ([Management.Automation.Language.AssignmentStatementAst]) | Where-Object {$_.Left.Extent.Text -eq '$script:EntryScripts'})) {
        foreach ($kv in (Find-Ast $assign.Right ([Management.Automation.Language.HashtableAst]))[0].KeyValuePairs) {
            $file=@(Find-Ast $kv.Item2 ([Management.Automation.Language.StringConstantExpressionAst]) | Where-Object {$_.StringConstantType -ne 'BareWord'})[-1].Value
            $entries[[string]$kv.Item1.SafeGetValue()]=Join-Path $Root $file
        }
    }
    if (-not $manifest.Count -or -not $export.Count -or -not $entries.Count) {$problems.Add('Cannot find FunctionsToExport, Export-ModuleMember or EntryScripts')}
    # Functions defined at module scope by the psm1 and the files it dot-sources,
    # following file-level dot-sources only (not those inside function bodies).
    $used=@{}
    $defined=@()
    $visited=@{}
    $queue=New-Object Collections.Generic.Queue[object]
    $queue.Enqueue($moduleAst)
    while ($queue.Count) {
        $ast=$queue.Dequeue()
        $file=[IO.Path]::GetFullPath($ast.Extent.File)
        if ($visited.ContainsKey($file)) {continue}
        $visited[$file]=$true
        $defined+=@(Find-Ast $ast ([Management.Automation.Language.FunctionDefinitionAst]) $false | ForEach-Object {$_.Name})
        foreach ($command in @(Find-Ast $ast ([Management.Automation.Language.CommandAst]) $false | Where-Object {$_.InvocationOperator -eq 'Dot'})) {
            $target=$command.CommandElements[0]
            $paths=@()
            $loop=$command.Parent
            while ($loop -and $loop -isnot [Management.Automation.Language.ForEachStatementAst]) {$loop=$loop.Parent}
            $template=@(Find-Ast $target ([Management.Automation.Language.ExpandableStringExpressionAst]))
            $literal=@(Find-Ast $target ([Management.Automation.Language.StringConstantExpressionAst]) | Where-Object {$_.StringConstantType -ne 'BareWord'})
            if ($target -is [Management.Automation.Language.MemberExpressionAst] -and $target.Expression.Extent.Text -eq '$script:EntryScripts') {
                $used[$target.Member.Value]='dot-sourced'
                $paths=@($entries[$target.Member.Value])
            }
            elseif ($template.Count -eq 1 -and $loop -and $target.Extent.Text -like '*$script:RepositoryRoot*') {
                $paths=@(Find-Ast $loop.Condition ([Management.Automation.Language.StringConstantExpressionAst]) |
                    ForEach-Object {Join-Path $Root $template[0].Value.Replace('$'+$loop.Variable.VariablePath.UserPath,$_.Value)})
            }
            elseif ($literal.Count -eq 1 -and -not $template.Count -and $target.Extent.Text -like '*$PSScriptRoot*') {
                $paths=@(Join-Path (Split-Path -Parent $file) $literal[0].Value)
            }
            else {$problems.Add("Cannot resolve dot-sourced file $($target.Extent.Text)")}
            foreach ($path in $paths) {$queue.Enqueue((Read-Ast $path))}
        }
    }
    foreach ($name in $export) {if ($defined -notcontains $name) {$problems.Add("$name is exported but never defined")}}
    # Shims that start an entry script must accept the same parameters.
    $seen=@{}
    foreach ($fn in @(Find-Ast $moduleAst ([Management.Automation.Language.FunctionDefinitionAst]) $false)) {
        $call=@(Find-Ast $fn.Body ([Management.Automation.Language.CommandAst]) | Where-Object {$_.GetCommandName() -eq 'Invoke-MsDefenderScript'})
        if (-not $call.Count) {continue}
        $target=@(Find-Ast $call[0] ([Management.Automation.Language.MemberExpressionAst]) | Where-Object {$_.Expression.Extent.Text -eq '$script:EntryScripts'})
        if (-not $target.Count -or -not $entries.ContainsKey($target[0].Member.Value)) {$problems.Add("$($fn.Name) starts an unknown script"); continue}
        $used[$target[0].Member.Value]=$fn.Name
        $scriptParams=Get-Parameters (Read-Ast $entries[$target[0].Member.Value]).ParamBlock
        $shim=Get-Parameters $fn.Body.ParamBlock
        $dropped=@(Find-Ast $fn.Body ([Management.Automation.Language.InvokeMemberExpressionAst]) |
            Where-Object {$_.Expression.Extent.Text -eq '$PSBoundParameters' -and $_.Member.Extent.Text -eq 'Remove'} |
            ForEach-Object {[string]$_.Arguments[0].SafeGetValue()})
        foreach ($name in @($scriptParams.Keys) + @($shim.Keys) | Select-Object -Unique) {
            $key="$($fn.Name)/$name"
            $issue=if (-not $shim.Contains($name)) {'is missing from the shim'}
                elseif (-not $scriptParams.Contains($name)) {if ($dropped -contains $name) {'is dropped by the shim'} else {'is passed to a script that does not declare it'}}
                elseif ($shim[$name] -cne $scriptParams[$name]) {"differs: shim $($shim[$name]), script $($scriptParams[$name])"}
            if (-not $issue) {continue}
            if ($Allowed.ContainsKey($key) -and $issue -ne 'is passed to a script that does not declare it') {$seen[$key]=$true}
            else {$problems.Add("$key $issue")}
        }
    }
    foreach ($key in $Allowed.Keys) {if (-not $seen.ContainsKey($key)) {$problems.Add("$key exception is no longer needed")}}
    foreach ($key in $entries.Keys) {if (-not $used.ContainsKey($key)) {$problems.Add("EntryScripts.$key is neither dot-sourced nor wrapped")}}
    $problems.ToArray()
}

# A synthetic module with one of each problem proves the checks can fail.
$sandbox=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('parity-'+[guid]::NewGuid().ToString('N')))).FullName
try {
    $null=[IO.Directory]::CreateDirectory((Join-Path $sandbox 'MSDefender'))
    $null=[IO.Directory]::CreateDirectory((Join-Path $sandbox 'analysis'))
    [IO.File]::WriteAllText((Join-Path $sandbox 'MSDefender\MSDefender.psd1'),"@{ FunctionsToExport = @('Invoke-Run','Get-One','Get-Lib','Get-One') }")
    [IO.File]::WriteAllText((Join-Path $sandbox 'lib.ps1'),'function Get-Lib {}')
    [IO.File]::WriteAllText((Join-Path $sandbox 'analysis\One.ps1'),'function Get-One {}')
    [IO.File]::WriteAllText((Join-Path $sandbox 'run.ps1'),"param([Parameter(Mandatory)][string]`$Name,[ValidateSet('A','C')][string]`$Mode,[ValidateRange(1,9)][int]`$Count,[long]`$Size,[switch]`$Kept)")
    [IO.File]::WriteAllText((Join-Path $sandbox 'MSDefender\MSDefender.psm1'),@'
$script:RepositoryRoot = Split-Path -Parent $PSScriptRoot
$script:EntryScripts = @{ Run = Join-Path $script:RepositoryRoot 'run.ps1'; Lib = Join-Path $script:RepositoryRoot 'lib.ps1'; Idle = Join-Path $script:RepositoryRoot 'idle.ps1' }
. $script:EntryScripts.Lib
foreach ($component in 'One') { . (Join-Path $script:RepositoryRoot "analysis/$component.ps1") }
function Invoke-Run {
    param([string]$Name,[ValidateSet('A','B')][string]$Mode,[ValidateRange(1,5)][int]$Count,[switch]$Extra,[switch]$Dropped)
    [void]$PSBoundParameters.Remove('Dropped')
    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.Run -Parameters $PSBoundParameters
}
Export-ModuleMember -Function Invoke-Run, Get-Missing, Get-One
'@)
    $found=@(Get-ParityProblem $sandbox @{'Invoke-Run/Kept'='documented';'Invoke-Run/Gone'='stale'})
    $expected=@('manifest lists Get-One more than once','Get-Lib is in FunctionsToExport but not*','Get-Missing is in Export-ModuleMember but not*',
        'Get-Missing is exported but never defined','Invoke-Run/Name differs:*mandatory(False)*mandatory(True)','Invoke-Run/Mode differs:*set(A|B)*set(A|C)*',
        'Invoke-Run/Count differs:*range(1..5)*range(1..9)*','Invoke-Run/Size is missing from the shim','Invoke-Run/Extra is passed to a script*',
        'Invoke-Run/Dropped is dropped by the shim','Invoke-Run/Gone exception is no longer needed','EntryScripts.Idle is neither*')
    foreach ($pattern in $expected) {Confirm-Parity (@($found | Where-Object {$_ -like $pattern}).Count -eq 1) "synthetic problem '$pattern'"}
    Confirm-Parity ($found.Count -eq $expected.Count) "synthetic problem count ($($found -join '; '))"
}
finally { Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue }

$found=@(Get-ParityProblem $repo $exceptions)
foreach ($problem in $found) {Write-Host "[FAIL] $problem" -ForegroundColor Red}
Confirm-Parity (-not $found.Count) 'MSDefender module exports and entry script shims'
Write-Host "[PASS] $checks module parity checks."
