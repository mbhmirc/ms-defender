#Requires -Version 5.1
# Exercise only the file generator, without Defender or elevation.
[CmdletBinding()]
param([string]$OutputRoot)

if (-not $OutputRoot) { $OutputRoot = Join-Path $PSScriptRoot 'results' }

$ErrorActionPreference = 'Stop'
$root = New-Item -ItemType Directory -Force -Path $OutputRoot
$parent = New-Item -ItemType Directory -Path (Join-Path $root.FullName ('sentinel ' + [guid]::NewGuid().ToString('N')))
$file = Join-Path $parent.FullName 'untouched.txt'
Set-Content -LiteralPath $file -Value 'preserve me'
$hash = (Get-FileHash -LiteralPath $file).Hash
foreach ($mode in 'PowerShell', 'Mixed', 'NativeExe') {
    & (Join-Path $PSScriptRoot '..\defender-workload.ps1') -DurationSeconds 4 -WorkDir $parent.FullName -Mode $mode
    if ((Get-FileHash -LiteralPath $file).Hash -ne $hash -or
        @(Get-ChildItem -LiteralPath $parent.FullName -Force).Count -ne 1) {
        throw "$mode modified the caller's files or left a workload directory behind."
    }
    Write-Host "[PASS] $mode isolated and cleaned up"
}
Remove-Item -LiteralPath $file
Remove-Item -LiteralPath $parent.FullName
