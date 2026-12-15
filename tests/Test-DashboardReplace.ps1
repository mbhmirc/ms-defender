# Windows readers may briefly hold the previous live page without delete sharing.
# A persistent lock must fail without erasing the last good page.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT') { return }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$source=Join-Path $PSScriptRoot 'fixtures/report-compare/current.json'
$dir=[IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot ('results/locked-'+[guid]::NewGuid().ToString('N'))))
$path=Join-Path $dir.FullName 'live.html'
[IO.File]::WriteAllText($path,'previous page')
# Warm up report generation before timing the simulated reader.
Export-MsDefenderDashboard -ReportPath $source -OutputPath (Join-Path $dir.FullName 'warmup.html') | Out-Null
$ready=[Threading.ManualResetEventSlim]::new()
$other=[PowerShell]::Create()
try {
    [void]$other.AddScript({
        param($Name,$Ready)
        $reader=[IO.File]::Open($Name,'Open','Read','Read')
        try { $Ready.Set();Start-Sleep -Milliseconds 450 }
        finally { $reader.Dispose() }
    }).AddArgument($path).AddArgument($ready)
    $pending=$other.BeginInvoke()
    if (-not $ready.Wait(5000)) {throw 'Reader did not acquire the page.'}
    Export-MsDefenderDashboard -ReportPath $source -OutputPath $path -Force | Out-Null
    $other.EndInvoke($pending)
} finally { $other.Dispose();$ready.Dispose() }
if (-not [IO.File]::ReadAllText($path).Contains('id="report-data"')) { throw 'Refresh lost its new payload.' }
$prior=(Get-FileHash -LiteralPath $path).Hash
$lock=[IO.File]::Open($path,'Open','Read','Read')
$failed=$false
try {
    try { Export-MsDefenderDashboard -ReportPath $source -OutputPath $path -Redact -Force | Out-Null }
    catch { $failed=$true }
} finally { $lock.Dispose() }
if (-not $failed -or (Get-FileHash -LiteralPath $path).Hash -ne $prior -or
    @(Get-ChildItem -LiteralPath $dir.FullName -File -Force).Count -ne 2) { throw 'Locked page was replaced, lost or left a partial update.' }
Write-Host '[PASS] Live report survives transient and persistent Windows file locks.'
