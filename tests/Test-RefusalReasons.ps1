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
$reason='Keep evidence outside the blocked directories and cloud sync folders.'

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

# The same trap hides every earlier refusal too, such as a parameter
# combination the script rejects, so the helper must come before the first throw.
$firstThrow=@($top | Where-Object { $_.Find({ param($node) $node -is [Management.Automation.Language.ThrowStatementAst] },$false) })[0]
Check-Refusal ($null -ne $firstThrow -and $firstThrow.Extent.Text -match 'IncludeProcesses requires resource sampling') 'the first refusal is the parameter check'
Check-Refusal ($close[0].Extent.StartOffset -lt $firstThrow.Extent.StartOffset -and $flag[0].Extent.StartOffset -lt $firstThrow.Extent.StartOffset) 'the transcript helper exists before the first refusal'
$early=New-Object System.Collections.Generic.List[string]
$early.Add('$IncludeProcesses=$true;$NoResourceSampling=$true')
foreach ($statement in $top) {
    if ($statement.Extent.EndOffset -gt $firstThrow.Extent.EndOffset) { break }
    if ($statement.Extent.Text -notmatch '^\s*\.\s') { $early.Add($statement.Extent.Text) }
}
$early.Add($traps[0].Extent.Text)
$early.Add("'REACHED-END'")
$work=Join-Path ([IO.Path]::GetTempPath()) ('RefusalReasons_'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
try {
    $child=Join-Path $work 'early.ps1'
    Set-Content -LiteralPath $child -Value $early -Encoding ASCII
    $previous=$ErrorActionPreference
    $ErrorActionPreference='Continue'
    try { $seen=(& $shell -NoProfile -ExecutionPolicy Bypass -File $child 2>&1 | Out-String) }
    finally { $ErrorActionPreference=$previous }
    $code=$LASTEXITCODE
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
$seen=$seen -replace '\s+',' '
Check-Refusal ($seen -notmatch 'Close-RunTranscript|transcriptStarted') "a parameter refusal is not replaced by a missing transcript helper: $seen"
Check-Refusal ($seen.Contains('IncludeProcesses requires resource sampling.')) "the user sees the parameter refusal: $seen"
Check-Refusal ($seen -notmatch 'REACHED-END' -and $code -ne 0) 'the parameter refusal still ends the run with an error'

# defender-monitor.ps1: a history folder that defender.ps1 would refuse turns
# Record now off at start-up and says why.
$monitorFile=Join-Path $repo 'defender-monitor.ps1'
$monitor=Get-ScriptAst $monitorFile
$capture=@($monitor.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Start-MonitorCapture' },$false))
Check-Refusal ($capture.Count -eq 1) 'one Start-MonitorCapture'
. ([scriptblock]::Create($capture[0].Extent.Text))
$script:started=0
function Start-Job { $script:started++;'synthetic job' }
$admin=$true;$SelfTest=$false;$scriptFile='unused';$base='C:\Synthetic';$RecordingSeconds=15
$record=New-Object psobject -Property @{Enabled=$true;Text='Record now'}
$state=@{Capture=$null;Exit=$false}
$captureBlock=$reason
Start-MonitorCapture
Check-Refusal ($script:started -eq 0 -and $null -eq $state.Capture -and $record.Enabled) 'no capture starts for a refused folder'
$captureBlock=$null
Start-MonitorCapture
Check-Refusal ($script:started -eq 1 -and $state.Capture -eq 'synthetic job' -and -not $record.Enabled) 'a capture still starts for a private folder'
Remove-Item Function:\Start-Job

if ($env:OS -eq 'Windows_NT') {
    $blocked=@(& $monitorFile -SelfTest -HistoryDirectory (Join-Path $repo 'synthetic-history') 3>&1 6>&1 | ForEach-Object { "$_" }) -join ' '
    Check-Refusal ($blocked.Contains($reason)) "the monitor names the refusal reason: $blocked"
    Check-Refusal ($blocked -match 'Record now' -and $blocked -match '-HistoryDirectory') "the monitor says what is off and what to change: $blocked"
    Check-Refusal ($blocked -match '\[PASS\]') 'the monitor still starts with a refused history folder'
    Check-Refusal (-not (Test-Path -LiteralPath (Join-Path $repo 'synthetic-history'))) 'the start-up check creates nothing'
    # The default folder is under the local application data folder.
    $clean=@(& $monitorFile -SelfTest 3>&1 6>&1 | ForEach-Object { "$_" }) -join ' '
    Check-Refusal ($clean -match '\[PASS\]' -and $clean -notmatch 'Record now') "the default history folder raises no warning: $clean"
    # Scheduled recordings into a refused folder would fail every time.
    $scheduled=$null
    try { & $monitorFile -SelfTest -RecordEveryMinutes 5 -HistoryDirectory (Join-Path $repo 'synthetic-history') 3>$null 6>$null }
    catch { $scheduled=$_.Exception.Message }
    Check-Refusal ($null -ne $scheduled -and ($scheduled.Contains($reason) -or $scheduled -match 'elevated')) "scheduled recordings refuse the folder at start-up: $scheduled"
}
Write-Host "[PASS] $script:checks refusal reason checks."
