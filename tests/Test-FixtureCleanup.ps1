#Requires -Version 5.1
# Runs a copy of the fixture script in a synthetic temporary checkout. The
# copy stops when it cannot load the report library, after its result folder
# has been chosen, so no fixture work runs here.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$source=Join-Path (Split-Path -Parent $PSScriptRoot) 'defender-offline-fixture-tests.ps1'
$sandbox=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('clean-'+[guid]::NewGuid().ToString('N')))).FullName
$hostName=if ($PSVersionTable.PSEdition -eq 'Desktop') {'powershell.exe'} elseif ($env:OS -eq 'Windows_NT') {'pwsh.exe'} else {'pwsh'}
$hostPath=Join-Path $PSHOME $hostName
$checks=0
function Confirm-Cleanup([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Fixture cleanup check failed for $Case"}
    $script:checks++
}
function New-Folder([string]$Relative) {
    $path=[IO.Directory]::CreateDirectory((Join-Path $sandbox $Relative)).FullName
    [IO.File]::WriteAllText((Join-Path $path 'synthetic.txt'),'synthetic')
    $path
}
function Invoke-Copy([string[]]$Extra) {
    $ErrorActionPreference='Continue'
    $null=& $hostPath -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $copy @Extra 2>&1
    $LASTEXITCODE
}
function Get-Runs { @([IO.Directory]::GetDirectories($results,'offline_*') | ForEach-Object {Split-Path -Leaf $_} | Sort-Object) }
try {
    $copy=Join-Path $sandbox 'defender-offline-fixture-tests.ps1'
    [IO.File]::Copy($source,$copy)
    $results=Join-Path $sandbox 'tests\results'
    $null=New-Folder 'tests\results\offline_20200101_000000'
    $null=New-Folder 'tests\results\offline_20200101_000001'
    $null=New-Folder 'tests\results\offline_keep'
    $null=New-Folder 'tests\results\ci'
    $outside=New-Folder 'outside'
    $linked=$false
    if ($env:OS -eq 'Windows_NT') {
        $null=New-Item -ItemType Junction -Path (Join-Path $results 'offline_20200101_000002') -Value $outside
        $linked=$true
    }
    $code=Invoke-Copy @()
    $runs=Get-Runs
    $fresh=@($runs | Where-Object {$_ -match '^offline_\d{8}_\d{6}$' -and $_ -notlike 'offline_2020*'})
    Confirm-Cleanup ($code -ne 0) 'copy stops before fixture work'
    Confirm-Cleanup ($fresh.Count -eq 1) 'default run creates one result folder'
    Confirm-Cleanup ($runs -notcontains 'offline_20200101_000000' -and $runs -notcontains 'offline_20200101_000001') 'default run removes older timestamped runs'
    Confirm-Cleanup ($runs -contains 'offline_keep' -and [IO.Directory]::Exists((Join-Path $results 'ci'))) 'other folders are kept'
    if ($linked) {
        Confirm-Cleanup ([IO.File]::Exists((Join-Path $outside 'synthetic.txt'))) 'linked folder target is never removed'
    }
    $null=New-Folder 'tests\results\offline_20200101_000003'
    $before=@(Get-Runs)
    $code=Invoke-Copy @('-OutputRoot',(Join-Path $sandbox 'chosen'))
    Confirm-Cleanup ($code -ne 0 -and [IO.Directory]::Exists((Join-Path $sandbox 'chosen'))) 'explicit output folder is used'
    Confirm-Cleanup ((@(Get-Runs) -join ',') -ceq ($before -join ',')) 'explicit output folder removes nothing'
}
finally {
    $junction=Join-Path $sandbox 'tests\results\offline_20200101_000002'
    if ([IO.Directory]::Exists($junction)) {[IO.Directory]::Delete($junction)}
    Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "[PASS] $checks fixture cleanup checks."
