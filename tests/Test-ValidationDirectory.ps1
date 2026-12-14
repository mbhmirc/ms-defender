#Requires -Version 5.1
<#
.SYNOPSIS
    Check a local run against its saved file hashes. For change detection,
    supply the manifest digest saved separately when the run was created.
.DESCRIPTION
    Verifies file contents, not the identity of the author or the current
    security state. No Defender cmdlets are run and no evidence is executed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [ValidatePattern('\A[a-fA-F0-9]{64}\z')][string]$ExpectedSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'validation/WindowsEvidence.ps1')
Test-ValidationManifest $Path $ExpectedSha256
