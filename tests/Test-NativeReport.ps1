#Requires -Version 5.1
# Exercise the reader without invoking Defender, WinRM or a live capture.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
& $module {
    $counts=0
    function Check-Native([bool]$Pass,[string]$Behavior) {
        if (-not $Pass) {throw "Native report handling failed for $Behavior"}
    }
    function Get-MpPerformanceReport {
        [CmdletBinding()]
        param($Path,[switch]$Raw)
        if (-not $Raw) { throw 'Raw report was not requested.' }
        $warning='warning: duplicate start event with same key dropped'
        if ($Path -eq 'terminating') { throw 'Terminating read failure' }
        if ($Path -eq 'nonterminating') { Write-Error 'Invalid JSON from parser' }
        if ($Path -eq 'fake') { Write-Error $warning }
        if ($Path -match 'duplicate|missing|unknown|native-failure') {
            if ($Path -eq 'unknown') { $warning+=' unexpected extra information' }
            $exception=[Management.Automation.RemoteException]::new($warning)
            [Management.Automation.ErrorRecord]::new($exception,'NativeCommandError','NotSpecified',$null)
        }
        if ($Path -eq 'native-failure') { $global:LASTEXITCODE=3 }
        if ($Path -eq 'missing') { return }
        if ($Path -eq 'extra') { 'unexpected output' }
        $report=[pscustomobject]@{TopScans=@([pscustomobject]@{Duration=1;Path='example.txt';ScanType='RealTimeScan'})}
        if ($Path -eq 'duplicate-empty') { $report.TopScans=@() }
        $report
    }
    $before=Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
    $old=if ($before) { $before.Value }
    try {
        $global:LASTEXITCODE=72
        $options=@{Path='valid';Raw=$true}
        $valid=Get-DefenderNativeReport $options
        Check-Native ($valid.TopScans.Count -eq 1 -and $valid.DuplicateStartWarnings -eq 0) 'ordinary report after unrelated process failure'
        Check-Native ($global:LASTEXITCODE -eq 72 -and -not $options.ContainsKey('ErrorAction')) 'preserve caller state'
        $notices=@()
        $observed=Get-DefenderNativeReport @{Path='duplicate';Raw=$true} -WarningVariable notices -WarningAction SilentlyContinue
        Check-Native ($observed.TopScans.Count -eq 1 -and $observed.DuplicateStartWarnings -eq 1 -and $notices.Count -eq 1) 'show known warning with returned scans'
        foreach ($case in 'fake','unknown','terminating','nonterminating','missing','native-failure','duplicate-empty','extra') {
            $failed=$false
            try { Get-DefenderNativeReport @{Path=$case;Raw=$true} -WarningAction SilentlyContinue |Out-Null } catch { $failed=$true }
            Check-Native $failed "reject $case"
            $counts++
        }
        $short=@(Get-DefenderTopScanContexts -TopScans $valid.TopScans -RawTicks)
        Check-Native ($short[0].DurationMs -eq 0.0001) 'preserve one tick'
        Write-Host "[PASS] $($counts+4) native report, warning, failure and precision checks."
    } finally {
        if ($before) { $global:LASTEXITCODE=$old }
        else { Remove-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
    }
}

# Use a private copy with no elevation branch and an inert replacement audit.
$parent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd([IO.Path]::DirectorySeparatorChar)
$leaf='single-check-'+[guid]::NewGuid().ToString('N')
$dir=[IO.Directory]::CreateDirectory((Join-Path $parent $leaf)).FullName
# The wrapper sets session-wide encodings. Restore them so that later tests in
# the same session still notice a missing -Encoding.
$savedDefaults=$global:PSDefaultParameterValues.Clone()
$savedConsole=[Console]::OutputEncoding
$savedPipe=$global:OutputEncoding
try {
    $source=[IO.File]::ReadAllText((Join-Path $repo 'defender-single-run.ps1'))
    $stub=$source -replace '(?s)if \(-not \(Test-IsAdministrator\)\) \{.*?\r?\n\}', ''
    if ($stub -eq $source -or $stub -match 'Start-Process|Invoke-ElevatedRelaunch') { throw 'Elevation branch cannot run in this fixture.' }
    # The wrapper refuses output inside its own folder, so keep the copy in a subfolder.
    $app=[IO.Directory]::CreateDirectory((Join-Path $dir 'app')).FullName
    $null=[IO.Directory]::CreateDirectory((Join-Path $app 'analysis'))
    $test=Join-Path $app 'defender-single-run.ps1'
    [IO.File]::WriteAllText($test,$stub,[Text.Encoding]::UTF8)
    foreach ($helper in 'Resolve-ScheduledStart.ps1','ElevationHelpers.ps1','analysis/LocalOutput.ps1') { Copy-Item -LiteralPath (Join-Path $repo $helper) -Destination (Join-Path $app $helper) }
    $fake=Join-Path $app 'defender.ps1'
    foreach ($code in 37,0) {
        [IO.File]::WriteAllText($fake,"exit $code")
        $target=Join-Path $dir "out-$code"
        & $test -OutputRoot $target -NoOpenReport *> $null
        $exit=$global:LASTEXITCODE
        $summary=Get-Content -LiteralPath (Join-Path $target 'run_summary.json') -Raw -Encoding UTF8|ConvertFrom-Json
        if ($code -and ($summary.ExitCode -ne $code -or $exit -ne $code)) {throw 'Wrapper lost the audit failure code.'}
        if (-not $code -and (-not $summary.ExitCode -or -not $exit)) {throw 'Missing report was marked successful.'}
    }
    [IO.File]::WriteAllText($fake,'param($ReportPath) [IO.File]::WriteAllText((Join-Path $ReportPath "DefenderPerf_Sample.json"),"{}");exit 0')
    $target=Join-Path $dir 'positive'
    & $test -OutputRoot $target -NoOpenReport *> $null
    if ($global:LASTEXITCODE -ne 0) { throw 'A completed audit should succeed.' }
    $summary=Get-Content -LiteralPath (Join-Path $target 'run_summary.json') -Raw -Encoding UTF8|ConvertFrom-Json
    if ($summary.ExitCode -or -not $summary.JsonReport) { throw 'Expected fresh report in the summary.' }
    $refused=$false
    try { & $test -OutputRoot (Join-Path $app 'inside') -NoOpenReport *> $null } catch { $refused=$true }
    if (-not $refused -or [IO.Directory]::Exists((Join-Path $app 'inside'))) { throw 'Output inside the checkout should be refused.' }
    if (-not (Get-Acl -LiteralPath $target).AreAccessRulesProtected) { throw 'New output folder should have a private DACL.' }
    Write-Host '[PASS] Single-run success, audit failure, missing report and private output checks.'
} finally {
    $global:PSDefaultParameterValues.Clear()
    foreach ($key in $savedDefaults.Keys) { $global:PSDefaultParameterValues[$key]=$savedDefaults[$key] }
    # A host without a console cannot set this. The wrapper ignores that as well.
    try { [Console]::OutputEncoding=$savedConsole } catch { }
    $global:OutputEncoding=$savedPipe
    $made=Get-Item -LiteralPath $dir -Force
    if ($made.Parent.FullName -ne $parent -or $made.Name -ne $leaf -or ($made.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected single-run fixture directory.'
    }
    Remove-Item -LiteralPath $made.FullName -Recurse -Force
}
