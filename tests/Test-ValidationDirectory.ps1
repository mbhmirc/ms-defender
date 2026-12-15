#Requires -Version 5.1
<#
.SYNOPSIS
    Check a local run against its saved file hashes. For change detection,
    supply the manifest digest saved separately when the run was created.
.DESCRIPTION
    Verifies file contents, not the identity of the author or the current
    security state. No Defender cmdlets are run and no evidence is executed.
    On Windows, -RecheckEvidence also checks the recorded event pairs
    and reproduces every workload investigation from its original files.
    The recheck writes no files and starts no captures or detection tests.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [ValidatePattern('\A[a-fA-F0-9]{64}\z')][string]$ExpectedSha256,
    [switch]$RecheckEvidence
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'validation/WindowsEvidence.ps1')
if ($RecheckEvidence) {
    Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -ErrorAction Stop
    . (Join-Path $PSScriptRoot 'validation/ReplayEvidence.ps1')
}
Test-ValidationManifest $Path $ExpectedSha256 -RecheckEvidence:$RecheckEvidence
