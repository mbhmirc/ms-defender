#Requires -Version 5.1
# Runs a copy of the offline gate against synthetic stubs in a temporary
# folder. Nothing from this checkout is executed except the gate itself.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$gate=Join-Path $PSScriptRoot 'Invoke-OfflineChecks.ps1'
$sandbox=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('gate-'+[guid]::NewGuid().ToString('N')))).FullName
$hostName=if ($PSVersionTable.PSEdition -eq 'Desktop') {'powershell.exe'} elseif ($env:OS -eq 'Windows_NT') {'pwsh.exe'} else {'pwsh'}
$hostPath=Join-Path $PSHOME $hostName
$checks=0
function Confirm-Gate([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Offline gate check failed for $Case"}
    $script:checks++
}
function Write-Text([string]$Relative,[string]$Text) {
    $path=Join-Path $sandbox $Relative
    $null=[IO.Directory]::CreateDirectory((Split-Path -Parent $path))
    [IO.File]::WriteAllText($path,$Text)
}
try {
    $copy=Join-Path $sandbox 'tests\Invoke-OfflineChecks.ps1'
    Write-Text 'tests\Invoke-OfflineChecks.ps1' ([IO.File]::ReadAllText($gate))
    # Replace every script the gate starts with a stub that only logs its name.
    $ast=[Management.Automation.Language.Parser]::ParseFile($gate,[ref]$null,[ref]$null)
    $steps=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true) |
        ForEach-Object {$_.GetCommandName()} | Where-Object {$_ -like '.\*'} | ForEach-Object {$_.Substring(2)})
    $fixture='defender-offline-fixture-tests.ps1'
    Confirm-Gate ($steps.Count -gt 3 -and $steps[0] -eq $fixture -and $steps -contains 'tests\Test-OfflineGate.ps1') 'gate step discovery'
    $log=Join-Path $sandbox 'ran.txt'
    $flag=Join-Path $sandbox 'fail.flag'
    foreach ($step in $steps) {
        $stub="[IO.File]::AppendAllText('$($log.Replace("'","''"))','$step'+[char]10)"
        if ($step -eq $fixture) {$stub+="`nif ([IO.File]::Exists('$($flag.Replace("'","''"))')) {exit 1}"}
        # Passing tests may leave a deliberate child failure code behind.
        elseif ($step -eq $steps[1]) {$stub+="`n`$global:LASTEXITCODE=5"}
        Write-Text $step $stub
    }
    # Broken files in excluded trees must not be parsed.
    foreach ($skipped in '.claude\worktrees\other\Broken.ps1','tests\results\offline_1\Broken.ps1','.git\hooks\Broken.ps1','tests\.git\Broken.psm1') {
        Write-Text $skipped 'function Broken {'
    }
    # Linked folders are not followed, so a link to a broken tree or a loop is skipped.
    if ($env:OS -eq 'Windows_NT') {
        $outside=[IO.Directory]::CreateDirectory("$sandbox-link").FullName
        [IO.File]::WriteAllText((Join-Path $outside 'Broken.ps1'),'function Broken {')
        $null=New-Item -ItemType Junction -Path (Join-Path $sandbox 'linked') -Value $outside
        $null=New-Item -ItemType Junction -Path (Join-Path $sandbox 'tests\loop') -Value $sandbox
    }
    function Invoke-Gate([string]$Style) {
        if (Test-Path -LiteralPath $log) {Remove-Item -LiteralPath $log}
        # Windows PowerShell turns redirected child stderr into errors under Stop.
        $ErrorActionPreference='Continue'
        $quoted=$copy.Replace("'","''")
        # A session caller has a Continue preference and its own LASTEXITCODE.
        $text=if ($Style -eq 'File') {
            & $hostPath -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $copy 2>&1
        } else {
            & $hostPath -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "`$ErrorActionPreference='Continue'; try { & '$quoted' } catch { Write-Output ('Gate error: '+`$_); exit 3 }; exit `$LASTEXITCODE" 2>&1
        }
        $code=$LASTEXITCODE
        $ran=@(if (Test-Path -LiteralPath $log) {[IO.File]::ReadAllLines($log) | Where-Object {$_}})
        [pscustomobject]@{Code=$code;Ran=$ran;Output=(@($text) -join "`n")}
    }
    foreach ($style in 'File','Session') {
        if (Test-Path -LiteralPath $flag) {Remove-Item -LiteralPath $flag}
        $run=Invoke-Gate $style
        Confirm-Gate ($run.Code -eq 0 -and ($run.Ran -join ',') -ceq ($steps -join ',')) "$style passing run skips excluded trees and runs every step"
        [IO.File]::WriteAllText($flag,'synthetic failure')
        $run=Invoke-Gate $style
        Confirm-Gate ($run.Code -ne 0 -and ($run.Ran -join ',') -ceq $fixture) "$style stops after a failed fixture run"
        Remove-Item -LiteralPath $flag
        Write-Text 'analysis\Bad.ps1' 'function Bad {'
        $run=Invoke-Gate $style
        Confirm-Gate ($run.Code -ne 0 -and $run.Ran.Count -eq 0 -and $run.Output -like '*Parse error in analysis\Bad.ps1 *') "$style parse error names the relative path"
        Remove-Item -LiteralPath (Join-Path $sandbox 'analysis\Bad.ps1')
    }
}
finally {
    # Remove links first so removing the sandbox never follows them.
    foreach ($link in (Join-Path $sandbox 'linked'),(Join-Path $sandbox 'tests\loop')) {if ([IO.Directory]::Exists($link)) {[IO.Directory]::Delete($link)}}
    Remove-Item -LiteralPath $sandbox,"$sandbox-link" -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "[PASS] $checks offline gate checks."
