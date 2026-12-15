#Requires -Version 5.1
<#
.SYNOPSIS
    Check the Windows Analyzer parameter map against a local Microsoft tool ZIP.
    Reads text only. No Microsoft scripts, stylesheets or collectors are invoked.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Path,[switch]$CheckComponentFields)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../analysis/TextInput.ps1')
. (Join-Path $PSScriptRoot '../analysis/Artifacts.ps1')
Add-Type -AssemblyName System.IO.Compression
$stream=[IO.File]::OpenRead((Get-Item -LiteralPath $Path).FullName)
$zip=$null
$sample=[IO.Path]::GetTempFileName()
try {
    $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read)
    $member=$zip.GetEntry('MDEClientAnalyzer.ps1')
    if (-not $member -or $member.Length -gt 8MB) { throw 'Expected a Microsoft Windows Client Analyzer tool package.' }
    $reader=[IO.StreamReader]::new($member.Open())
    try { $source=$reader.ReadToEnd() } finally { $reader.Dispose() }
    $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$errors)
    if ($errors -or -not $ast.ParamBlock.Parameters) { throw 'Unknown Analyzer script format.' }
    $flags=0
    $names=0
    foreach ($param in $ast.ParamBlock.Parameters) {
        $alias=$param.Attributes | Where-Object { $_.TypeName.Name -eq 'Alias' }
        if (-not $alias) { continue }
        $values=@($alias.PositionalArguments | ForEach-Object { $_.Value })
        $expected='-'+$values[0].ToLowerInvariant()
        $flags++
        foreach ($name in ($values+@($param.Name.VariablePath.UserPath))) {
            [IO.File]::WriteAllText($sample,"### MDE CommandLine usage information ###`n-$name")
            $found=@(Get-AnalyzerOptions $sample)
            if ($found.Count -ne 1 -or $found[0].Option -cne $expected) { throw 'Analyzer parameter mapping requires review.' }
            $names++
        }
    }
    if ($CheckComponentFields) {
        # Inspect literal section names only. Never invoke a command from
        # the supplied package or evaluate expressions in its arguments.
        $rules=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../analysis/AnalyzerFields.json')))
        $expectedFields=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($group in $rules.Sections.PSObject.Properties) {
            if ($group.Name -eq 'Registration') { continue }
            foreach ($field in ($group.Value.Fields+$group.Value.Withheld)) {
                if ($group.Name -eq 'EDRCompInfo' -and $field -in 'Service','state') {continue}
                if (!$expectedFields.Add($group.Name+'.'+$field)) {throw 'Repeated Analyzer rule.'}
            }
        }
        $observed=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $commands=$ast.FindAll({
            param($node)
            $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Write-Report'
        },$true)
        foreach ($command in $commands) {
            $parts=$command.CommandElements
            $pair=@{}
            for ($i=1;$i -lt $parts.Count;$i++) {
                if ($parts[$i] -isnot [Management.Automation.Language.CommandParameterAst]) {continue}
                $key=$parts[$i].ParameterName
                if ($key -notin 'section','subsection') {continue}
                if ($pair.ContainsKey($key) -or $parts[$i].Argument -or $i+1 -ge $parts.Count -or
                    $parts[$i+1] -isnot [Management.Automation.Language.StringConstantExpressionAst]) {
                    throw 'Review dynamic or repeated Analyzer component field.'
                }
                $pair[$key]=$parts[$i+1].Value
            }
            if ($pair.Count -ne 2) {throw 'Review missing Analyzer component section.'}
            $null=$observed.Add($pair.section+'.'+$pair.subsection)
        }
        if (!$observed.SetEquals($expectedFields)) {throw 'Analyzer component fields changed. Review the privacy rules.'}
        Write-Host "[PASS] Verified $($observed.Count) distinct component fields from $($commands.Count) literal calls."
    }
    if ($flags -ne 20) { throw 'Analyzer parameter count changed. Check for new output types.' }
    if ($source -notmatch 'MDE CommandLine usage information') { throw 'Analyzer argument log format changed.' }
    Write-Host "[PASS] Verified $flags aliased parameters and $names spellings in the Microsoft package without executing it."
} finally {
    if ($zip) { $zip.Dispose() }
    $stream.Dispose()
    Remove-Item -LiteralPath $sample -Force
}
