#Requires -Version 5.1
<#
.SYNOPSIS
    Replay saved Windows Defender ETL recordings in a fresh shell.
.DESCRIPTION
    Load only the analysis needed by Import-MsDefenderRecording. No new
    capture, settings changes, browser launch or profile installation.
    Inputs and reports must stay on local storage outside sync folders.
    Choose an output folder outside this checkout.
.PARAMETER PlatformReader
    Use the installed, signed Microsoft reader for a wider replay. Its
    first use compiles the readers. The default uses Get-MpPerformanceReport.
.EXAMPLE
    .\defender-replay.ps1 -Path C:\Traces\build.etl -OutputPath C:\Reports\build
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$Path,
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$SourceHost,
    [ValidateRange(0,86400)][int]$RecordingSeconds=0,
    [ValidateRange(1,1000)][int]$TopN=25,
    [ValidateRange(0,100000)][int]$ScanLimit=0,
    [ValidateRange(0,900000)][int]$MinDurationMs=0,
    [ValidateRange(1,100)][int]$Nested=3,
    [switch]$PlatformReader
)
$ErrorActionPreference='Stop'
$options=@{}+$PSBoundParameters
$script:RepositoryRoot=$PSScriptRoot
. (Join-Path $PSScriptRoot 'defender-report-lib.ps1') -ReplayTablesOnly
. (Join-Path $PSScriptRoot 'dashboard/Export-Dashboard.ps1')
$components='History','TraceProfile','LocalOutput','Replay'
if ($PlatformReader) { $components+='ScanBreakdown','JsonReader' }
foreach ($component in $components) {
    . (Join-Path $PSScriptRoot "analysis/$component.ps1")
}
Import-MsDefenderRecording @options -LocalOnly
