#Requires -Version 5.1
<#
.SYNOPSIS
    Check the Windows Analyzer parameter map against a local Microsoft tool ZIP.
    Reads text only. No Microsoft scripts, stylesheets or collectors are invoked.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Path)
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
    if ($flags -ne 20) { throw 'Analyzer parameter count changed. Check for new output types.' }
    if ($source -notmatch 'MDE CommandLine usage information') { throw 'Analyzer argument log format changed.' }
    Write-Host "[PASS] Verified $flags aliased parameters and $names spellings in the Microsoft package without executing it."
} finally {
    if ($zip) { $zip.Dispose() }
    $stream.Dispose()
    Remove-Item -LiteralPath $sample -Force
}
