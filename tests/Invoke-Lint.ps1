#Requires -Version 5.1
# Advisory lint with PSScriptAnalyzerSettings.psd1. It is not part of the
# offline gate or CI, prints a summary and never fails.
[CmdletBinding()]
param([ValidateRange(0,10000)][int]$Detail=25)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
    Write-Host 'PSScriptAnalyzer is not installed. Skipping lint.'
    return
}
try {
    Import-Module PSScriptAnalyzer
    $settings=Join-Path $root 'PSScriptAnalyzerSettings.psd1'
    # Skip git metadata, other worktrees, generated results and linked folders.
    $files=New-Object System.Collections.Generic.List[string]
    $folders=New-Object System.Collections.Generic.Queue[string]
    $folders.Enqueue($root)
    while ($folders.Count) {
        foreach ($item in Get-ChildItem -LiteralPath $folders.Dequeue()) {
            $relative=$item.FullName.Substring($root.Length).TrimStart('\','/').Replace('/','\')
            if ($item.PSIsContainer) {
                if ($item.Name -ne '.git' -and $relative -notin '.claude\worktrees','tests\results' -and
                    -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {$folders.Enqueue($item.FullName)}
            }
            elseif ($item.Extension -in '.ps1','.psm1','.psd1') {$files.Add($item.FullName)}
        }
    }
    $findings=@(foreach ($file in $files) {
        try {Invoke-ScriptAnalyzer -Path $file -Settings $settings}
        catch {Write-Warning "Lint could not analyze $($file.Substring($root.Length + 1)): $($_.Exception.Message)"}
    })
    Write-Host "Lint: $($findings.Count) finding(s) in $($files.Count) file(s)."
    foreach ($group in @($findings | Group-Object RuleName | Sort-Object Count -Descending)) {
        Write-Host ('{0,6} {1}' -f $group.Count,$group.Name)
    }
    foreach ($finding in @($findings | Sort-Object ScriptPath,Line | Select-Object -First $Detail)) {
        Write-Host ('{0}:{1} {2} {3}' -f $finding.ScriptPath.Substring($root.Length + 1),$finding.Line,$finding.RuleName,$finding.Message)
    }
}
catch {Write-Warning "Lint did not complete: $($_.Exception.Message)"}
