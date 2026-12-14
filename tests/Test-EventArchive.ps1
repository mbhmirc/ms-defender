#Requires -Version 5.1
<#
.SYNOPSIS
    Check a local Defender report and a real EVTX round trip without generating
    alerts. With no parameters use up to two existing non-threat records.
    Test-Detection supplies its verified pair for the positive case.
#>
[CmdletBinding(DefaultParameterSetName='Ordinary')]
param(
    [Parameter(Mandatory,ParameterSetName='Threat')]$Detection,
    [Parameter(Mandatory,ParameterSetName='Threat')]$Action,
    [string]$SaveEventLog
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($env:OS -ne 'Windows_NT') { throw 'Windows event logs are required.' }
if ($SaveEventLog) {
    $SaveEventLog=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SaveEventLog)
    if ([IO.Path]::GetExtension($SaveEventLog) -ne '.evtx' -or
        -not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($SaveEventLog)) -or (Test-Path -LiteralPath $SaveEventLog)) {
        throw 'Choose a new .evtx file in an existing local directory.'
    }
}
Import-Module (Join-Path $PSScriptRoot '..\MSDefender\MSDefender.psd1') -Force
$channel='Microsoft-Windows-Windows Defender/Operational'
$provider='Microsoft-Windows-Windows Defender'
$positive=$PSCmdlet.ParameterSetName -eq 'Threat'
$stage='select records'
$owned=$null
try {
    if ($positive) {
        $pair=$Detection.DetectionId
        if (-not $pair -or $Action.DetectionId -ne $pair -or $Detection.Id -ne 1116 -or
            $Action.Id -ne 1117 -or $Action.Record -le $Detection.Record) { throw 'Invalid pair.' }
        $expected=@($Detection,$Action)
    } else {
        $query=@{LogName=$channel;ProviderName=$provider;Id=1000,1001,1150,1151,2000,5000,5007}
        $expected=@(Get-WinEvent -FilterHashtable $query -MaxEvents 2 -ErrorAction Stop | ForEach-Object {
            try { [pscustomobject]@{Record=[long]$_.RecordId;Id=$_.Id} } finally { $_.Dispose() }
        })
    }
    if ($expected.Count -lt 1) { throw 'No source events.' }
    $dir=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('DefenderReplay_'+[guid]::NewGuid().ToString('N'))
    $owned=New-Item -ItemType Directory -Path $dir
    $stage='endpoint report'
    $report=Export-MsDefenderDiagnostics -OutputPath $dir -Detailed -Limit 50 -WarningAction SilentlyContinue
    $live=Get-Content -LiteralPath $report.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $live.Endpoint.Detections -or -not (Test-Path -LiteralPath $report.HtmlReport)) { throw 'Missing endpoint results.' }
    $stage='filtered event log export'
    $file=Join-Path $dir 'WindowsDefenderOperational.evtx'
    $predicate=($expected | ForEach-Object { 'EventRecordID='+[long]$_.Record }) -join ' or '
    & (Join-Path ([Environment]::SystemDirectory) 'wevtutil.exe') epl $channel $file "/q:*[System[($predicate)]]" *> $null
    if ($LASTEXITCODE) { throw 'Event export failed.' }
    $stage='direct event file replay'
    $direct=Import-MsDefenderSupportBundle -Path $file -OutputPath $dir -WarningAction SilentlyContinue
    $single=Get-Content -LiteralPath $direct.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($single.ReportMetadata.BundleType -ne 'EVTX' -or $single.ReportMetadata.SourceSha256 -ne (Get-FileHash -LiteralPath $file).Hash -or
        $single.SupportBundle.Events.Count -ne $expected.Count -or $single.SupportBundle.Activity.Limited) { throw 'Single EVTX replay mismatch.' }
    $stage='event ZIP replay'
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=Join-Path $dir 'events.zip'
    $zip=[IO.Compression.ZipFile]::Open($archive,[IO.Compression.ZipArchiveMode]::Create)
    try { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$file,'EventLogs/WindowsDefenderOperational.evtx') }
    finally { $zip.Dispose() }
    $report2=Import-MsDefenderSupportBundle -Path $archive -OutputPath $dir -WarningAction SilentlyContinue
    $offline=Get-Content -LiteralPath $report2.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
    $bundle=$offline.SupportBundle
    if ($bundle.Events.Count -ne $expected.Count -or $bundle.Files[0].Status -ne 'Analysed' -or
        -not (Test-Path -LiteralPath $report2.HtmlReport)) { throw 'Incomplete event replay.' }
    foreach ($row in $expected) {
        $exact=@($bundle.Events | Where-Object { $_.Record -eq $row.Record -and $_.Id -eq $row.Id -and $_.Provider -eq $provider })
        if ($exact.Count -ne 1) { throw 'Unexpected record in archive.' }
    }
    Write-Host "[PASS] Defender endpoint report and EVTX ZIP replay. Verified provider, event and record IDs for $($expected.Count) records."
    if ($positive) {
        foreach ($source in 'Endpoint','SupportBundle','EVTX') {
            $stage="$source report verification"
            if ($source -eq 'Endpoint') { $results=$live.Endpoint;$page=$report.HtmlReport }
            elseif ($source -eq 'EVTX') { $results=$single.SupportBundle;$page=$direct.HtmlReport }
            else { $results=$bundle;$page=$report2.HtmlReport }
            $records=$results.Detections
            $incident=@($results.Activity.Incidents | Where-Object { $_.Link -eq $pair -and $_.Outcome -eq 'Protective action recorded' })
            if ($incident.Count -ne 1 -or $incident[0].StartRecord -ne $Detection.Record -or $incident[0].EndRecord -ne $Action.Record -or
                $null -eq $incident[0].ElapsedMs -or $incident[0].ElapsedMs -lt 0) { throw 'No verified response interval.' }
            $linked=@($records | Where-Object { $_.DetectionId -eq $pair -and $_.Record -in $Detection.Record,$Action.Record })
            $html=[IO.File]::ReadAllText($page)
            if ($linked.Count -ne 2 -or $linked.Id -notcontains 1116 -or $linked.Id -notcontains 1117 -or
                $linked.Outcome -notcontains 'Protective action recorded' -or -not $html.Contains($pair)) {
                throw 'Linked detection evidence missing from report.'
            }
            Write-Host "[PASS] Detection and response preserved in $source JSON and HTML."
        }
    } else {
        if ($bundle.Detections.Count -ne 0 -or $single.SupportBundle.Detections.Count -ne 0 -or
            $bundle.Activity.Detections -or $single.SupportBundle.Activity.ProtectiveResponses) { throw 'Unexpected detection from non-threat records.' }
        Write-Host '[PASS] Ordinary Defender events produced no false detection in the imported report.'
    }
    if ($SaveEventLog) {
        $stage='copy selected records'
        [IO.File]::Copy($file,$SaveEventLog,$false)
        if ((Get-FileHash -LiteralPath $SaveEventLog).Hash -ne $single.ReportMetadata.SourceSha256) {
            throw 'The preserved event log digest changed.'
        }
        Write-Host '[PASS] Selected EVTX preserved locally with a matching digest.'
    }
} catch {
    $info=$_.Exception.GetBaseException().GetType().Name
    throw "Event archive test failed during $stage at line $($_.InvocationInfo.ScriptLineNumber) ($info). Raw evidence kept local."
} finally {
    if ($owned -and (Test-Path -LiteralPath $owned.FullName)) {
        if ((Get-Item -LiteralPath $owned.FullName -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Temporary directory replaced. Cleanup stopped.' }
        Remove-Item -LiteralPath $owned.FullName -Recurse -Force
    }
}
Write-Host '[PASS] Temporary event archive and endpoint reports removed.'
