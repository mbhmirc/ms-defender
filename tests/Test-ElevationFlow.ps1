#Requires -Version 5.1
# Runs private copies of the wrappers with fake elevation, a fake audit and a
# fake harness. Nothing is elevated, recorded or changed in Defender.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
$script:checks=0
function Check-Flow([bool]$Pass,[string]$Label) {
    if (-not $Pass) { throw "Elevation flow check failed: $Label" }
    $script:checks++
}
. (Join-Path $repo 'Resolve-ScheduledStart.ps1')

# A UTC start is the same instant in local time. Offset-free input stays local.
$utc=[datetime]::UtcNow.AddDays(2)
$request=Resolve-ScheduledStart -ExplicitStart $utc -ExplicitStartSpecified $true
Check-Flow ($request.StartAt.Kind -eq [DateTimeKind]::Local -and $request.StartAt.ToUniversalTime().Ticks -eq $utc.Ticks) 'convert a UTC start to local time'
$local=[datetime]'2099-01-02T23:30:00'
Check-Flow ((Resolve-ScheduledStart -ExplicitStart $local -ExplicitStartSpecified $true).StartAt.Ticks -eq $local.Ticks) 'keep an offset-free start as local time'

$parent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd([IO.Path]::DirectorySeparatorChar)
$leaf='elevation-flow-'+[guid]::NewGuid().ToString('N')
$dir=[IO.Directory]::CreateDirectory((Join-Path $parent $leaf)).FullName
$oldAdmin=$env:MSDEFENDER_FLOW_ADMIN
$oldLine=$env:MSDEFENDER_FLOW_LINE
$oldExit=Get-Variable -Name LASTEXITCODE -Scope Global -ValueOnly -ErrorAction SilentlyContinue
try {
    $app=[IO.Directory]::CreateDirectory((Join-Path $dir 'app')).FullName
    $null=[IO.Directory]::CreateDirectory((Join-Path $app 'analysis'))
    foreach ($name in 'defender-single-run.ps1','defender-validation-loop.ps1','Resolve-ScheduledStart.ps1','analysis/LocalOutput.ps1','defender-report-lib.ps1') {
        Copy-Item -LiteralPath (Join-Path $repo $name) -Destination (Join-Path $app $name)
    }
    # The fakes replace the real relaunch, so no UAC prompt is possible.
    [IO.File]::WriteAllText((Join-Path $app 'ElevationHelpers.ps1'),([IO.File]::ReadAllText((Join-Path $repo 'ElevationHelpers.ps1'))+@'

function Test-IsAdministrator { return $env:MSDEFENDER_FLOW_ADMIN -eq '1' }
function Start-PowerShellRelaunch {
    param($FilePath,$Arguments,$WorkingDirectory)
    [IO.File]::WriteAllText($env:MSDEFENDER_FLOW_LINE,$Arguments)
    return [pscustomobject]@{ ExitCode=0 }
}
'@))
    [IO.File]::WriteAllText((Join-Path $app 'defender.ps1'),'throw "The audit must not run here."')
    [IO.File]::WriteAllText((Join-Path $app 'defender-test.ps1'),@'
param($RecordingSeconds,$TopN,$MinDurationMs,$OutputRoot,$SyntheticWorkloadMode,[switch]$NoAutoClose,[switch]$NoOpenReport,[switch]$StrictCAB,[switch]$AIMode)
$data=[ordered]@{Verdict='PASS';Passed=1;Warned=0;Failed=0;LogFile='';ReportDir='';PSEdition=[string]$PSVersionTable.PSEdition;PSVersion=$PSVersionTable.PSVersion.ToString()}
[IO.File]::WriteAllText([IO.Path]::Combine($OutputRoot,'test_result_1.json'),(ConvertTo-Json $data))
exit 0
'@)
    $env:MSDEFENDER_FLOW_LINE=Join-Path $dir 'line.txt'
    $env:MSDEFENDER_FLOW_ADMIN='0'
    foreach ($name in 'defender-single-run.ps1','defender-validation-loop.ps1') {
        $target=Join-Path $app $name
        & $target -OutputRoot (Join-Path $dir 'unused') -StartAtTime '23:30' *> $null
        $line=[IO.File]::ReadAllText($env:MSDEFENDER_FLOW_LINE)
        Check-Flow ($line -match '-StartAtTime 23:30(\s|$)' -and $line -notmatch '-StartAt\s') "$name lets the elevated run resolve -StartAtTime, got [$line]"
        & $target -OutputRoot (Join-Path $dir 'unused') -StartAt '2099-01-02T23:30:00' *> $null
        $line=[IO.File]::ReadAllText($env:MSDEFENDER_FLOW_LINE)
        Check-Flow ($line -match '-StartAt 2099-01-02T23:30:00' -and $line -notmatch '-StartAtTime') "$name passes an exact -StartAt, got [$line]"
    }
#LOOP
}
finally {
    $env:MSDEFENDER_FLOW_ADMIN=$oldAdmin
    $env:MSDEFENDER_FLOW_LINE=$oldLine
    $global:LASTEXITCODE=$oldExit
    $made=Get-Item -LiteralPath $dir -Force
    if ($made.Parent.FullName -ne $parent -or $made.Name -ne $leaf -or ($made.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected elevation flow fixture directory.'
    }
    Remove-Item -LiteralPath $made.FullName -Recurse -Force
}
Write-Host "[PASS] $script:checks scheduling, elevation flow and validation loop checks."
