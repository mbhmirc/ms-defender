#Requires -Version 5.1
# One command may produce several error lines or none. Never record the arguments.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('commands-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Commands([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Command evidence failed for $Name"}
    $checks.Add($Name)
}
$marker='MpCmdRun: Command Line: "C:\Private\MpCmdRun.exe"'
$end='MpCmdRun: End Time: 2026-03-08'
$live=@(
    'ERROR: earlier fragment 0x80000042'
    "$marker Scan -File secret.file"
    ' Start Time: 2026-03-08'
    'ERROR: scan failed hr=0x80070005'
    'Another step failed with error 0x80070005'
    'SUCCEEDED with hr=0x00000000'
    $end
    "$marker -Scan -File private.file"
    'No error'
    'Error code: 0x00000000'
    $end
    "$marker SignatureUpdate -PrivateArgument"
    'ERROR: Signature Update failed with hr=0x80070643'
    "$marker -GetFiles"
    $end
    "$marker -ScanExtra -private"
    $end
)
$previous=@(
    "$marker -SignatureUpdate"
    'Failed to retrieve update, hr=0x80070643'
    $end
    'MpCmdRun: Command Line: "C:\Private\NotMpCmdRun.exe" -Scan'
    $end
    "$marker -CheckExclusion -Path private.file"
)
$file=Join-Path $src 'MpCmdRun-System.log'
$backup=$file+'.bak'
[IO.File]::WriteAllLines($file,$live,[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines($backup,$previous,[Text.UnicodeEncoding]::new($false,$false))
$direct=Get-MsDefenderCabIntelligence -ExtractedDirectory $src
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package=Join-Path $dir 'test.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($src,$package)
$import=Import-MsDefenderSupportBundle -Path $package -OutputPath $dir
$saved=Get-Content -LiteralPath $import.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
Check-Commands ($direct.MpCmdRunLogs.FailureEventCount -eq $saved.CABIntelligence.MpCmdRunLogs.FailureEventCount) 'backup included by both entry points'
foreach ($result in $direct,$saved.CABIntelligence) {
    $cmd=$result.MpCmdRunLogs
    Check-Commands ($cmd.FailureEventCount -eq 5 -and $cmd.UnscopedMarkers -eq 1) 'error lines and out-of-block markers'
    Check-Commands ($cmd.Commands -eq 8 -and $cmd.Ended -eq 6 -and $cmd.WithMarkers -eq 3) 'commands, end markers, and command-level counts'
    $scan=@($cmd.Operations|Where-Object Operation -eq 'Scan')
    Check-Commands ($scan.Count -eq 1 -and $scan[0].Commands -eq 2 -and $scan[0].Ended -eq 2 -and $scan[0].FailureLines -eq 2 -and $scan[0].WithMarkers -eq 1) 'no double counting, lookalike or command suffix'
    Check-Commands ($scan[0].FirstLine -eq 2 -and $scan[0].LastLine -eq 8 -and $scan[0].FirstMarker -eq 4) 'line references'
    $updates=@($cmd.Operations|Where-Object Operation -eq 'Intelligence update')
    Check-Commands ($updates.Count -eq 2 -and ($updates|Measure-Object Ended -Sum).Sum -eq 1) 'end markers cannot cross members or clock resets'
    Check-Commands (@($cmd.Operations|Where-Object Operation -eq 'Other').Count -eq 2) 'unknown commands remain unclassified'
    Check-Commands (@($cmd.Operations|Where-Object Copy -eq 'Backup').Count -eq 3) 'backup separation'
    Check-Commands (($cmd|ConvertTo-Json -Depth 10) -notmatch 'private|secret|ScanExtra|NotMpCmdRun|\.exe|SUCCEEDED') 'omit paths, switches, input and free text'
    foreach ($row in $cmd.Operations) {
        if ($row.SourceHash -ne (Get-FileHash -LiteralPath (Join-Path $src $row.SourceFile)).Hash) {throw 'Original member hash mismatch.'}
    }
}
Copy-Item -LiteralPath $import.HtmlReport -Destination (Join-Path $OutputRoot 'cmd-history.html') -Force
Write-Host "[PASS] $($checks.Count) per-command counts, boundaries, backup parity and privacy checks."
