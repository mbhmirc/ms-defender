#Requires -Version 5.1
# A refused report or history folder must reach the user with its own reason.
# Nothing here runs defender.ps1 or starts a capture: statements are taken from
# the scripts with the PowerShell parser and run with fakes.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
$script:checks=0
function Check-Refusal([bool]$Pass,[string]$Label) {
    if (-not $Pass) { throw "Refusal reason check failed: $Label" }
    $script:checks++
}
function Get-ScriptAst([string]$Path) {
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw "Parse errors in $Path" }
    $ast
}
$reason='Keep evidence outside the blocked directories and OneDrive.'

# defender.ps1: the script-wide trap calls Close-RunTranscript, so the function
# and the state it reads must exist before the report path can be refused.
$audit=Get-ScriptAst (Join-Path $repo 'defender.ps1')
$top=@($audit.EndBlock.Statements)
$resolve=@($top | Where-Object { $_.Extent.Text -match 'New-PrivateOutputDirectory' })[0]
Check-Refusal ($null -ne $resolve) 'defender.ps1 resolves the report path with New-PrivateOutputDirectory'
$close=@($top | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq 'Close-RunTranscript' })
Check-Refusal ($close.Count -eq 1) 'one top-level Close-RunTranscript'
$flag=@($top | Where-Object { $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq '$script:transcriptStarted' })
Check-Refusal ($flag.Count -eq 1) 'one top-level transcript state assignment'
$traps=@($audit.EndBlock.Traps | Where-Object { $_.Extent.Text -match 'Close-RunTranscript' })
Check-Refusal ($traps.Count -eq 1) 'the script-wide trap closes the transcript'
Check-Refusal ($close[0].Extent.StartOffset -lt $resolve.Extent.StartOffset) 'Close-RunTranscript is defined before the report path is resolved'
Check-Refusal ($flag[0].Extent.StartOffset -lt $resolve.Extent.StartOffset) 'the transcript state is set before the report path is resolved'

# Run the real statements up to the refusal in a child of this edition.
$lines=New-Object System.Collections.Generic.List[string]
$lines.Add('Set-StrictMode -Version Latest')
$lines.Add("function Get-DefenderPrivateOutputRoot { param([string]`$Child) 'C:\Synthetic\reports' }")
$lines.Add("function New-PrivateOutputDirectory { param(`$Path,`$Repository) throw '$reason' }")
$lines.Add("`$ReportPath='.\reports'")
foreach ($statement in $top) {
    if ($statement.Extent.EndOffset -gt $resolve.Extent.EndOffset) { break }
    if ($statement.Extent.Text -match 'transcriptStarted|\$ReportPath|Close-RunTranscript') { $lines.Add($statement.Extent.Text) }
}
$lines.Add($traps[0].Extent.Text)
$lines.Add("'REACHED-END'")
$work=Join-Path ([IO.Path]::GetTempPath()) ('RefusalReasons_'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
try {
    $child=Join-Path $work 'top.ps1'
    Set-Content -LiteralPath $child -Value $lines -Encoding ASCII
    $shell=(Get-Process -Id $PID).Path
    $previous=$ErrorActionPreference
    $ErrorActionPreference='Continue'
    try { $seen=(& $shell -NoProfile -ExecutionPolicy Bypass -File $child 2>&1 | Out-String) }
    finally { $ErrorActionPreference=$previous }
    $code=$LASTEXITCODE
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
$seen=$seen -replace '\s+',' '
Check-Refusal ($seen -notmatch 'Close-RunTranscript|transcriptStarted') "the refusal is not replaced by a missing transcript helper: $seen"
Check-Refusal ($seen.Contains($reason)) "the user sees the refusal reason: $seen"
Check-Refusal ($seen -notmatch 'REACHED-END' -and $code -ne 0) 'the refusal still ends the run with an error'

Write-Host "[PASS] $script:checks refusal reason checks."
