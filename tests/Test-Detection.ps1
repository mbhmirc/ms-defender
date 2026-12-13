#Requires -Version 5.1
<#
.SYNOPSIS
    Opt-in live validation. Creates one standard EICAR text test file in a
    private temporary subdirectory. This can trigger genuine security alerts.
    Does not execute it, change Defender settings or clear detection history.
.PARAMETER ScanIfPresent
    If the file remains after ten seconds, request a custom scan of the new
    test directory only. This is a separate control for on-demand scanning.
#>
[CmdletBinding()]
param([switch]$Eicar,[switch]$ScanIfPresent,[ValidateRange(15,180)][int]$TimeoutSeconds=75)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $Eicar) { throw 'Live EICAR validation requires explicit -Eicar on an authorised Windows test machine.' }
if ($env:OS -ne 'Windows_NT') { throw 'Windows Defender Antivirus is required.' }
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'MSDefender\MSDefender.psd1') -Force
$module=Get-Module MSDefender
$channel='Microsoft-Windows-Windows Defender/Operational'
$stage='preflight'
$owned=$null
try {
    $health=Get-MpComputerStatus
    if (-not $health.AntivirusEnabled -or -not $health.RealTimeProtectionEnabled -or
        -not (Get-WinEvent -ListLog $channel).IsEnabled) { throw 'Active protection and event logging required.' }
    $stage='official test file download'
    # Never store the test signature in the repository or invoke downloaded content.
    $request=[Net.WebRequest]::Create('https://secure.eicar.org/eicar.com.txt')
    $request.AllowAutoRedirect=$false
    $request.Timeout=20000
    $request.ReadWriteTimeout=20000
    $response=$request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw 'Unexpected status.' }
        $reader=[IO.BinaryReader]::new($response.GetResponseStream())
        try { $bytes=$reader.ReadBytes(69) } finally { $reader.Dispose() }
    } finally { $response.Dispose() }
    $stage='official file verification'
    $hash=[Security.Cryptography.SHA256]::Create()
    try { $digest=[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','') } finally { $hash.Dispose() }
    if ($bytes.Length -ne 68 -or $digest -ne '275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F') {
        throw 'Unexpected file. No write attempted.'
    }
    Write-Host '[PASS] EICAR text test verified by length and SHA-256.'
    $stage='event watermark'
    $before=Get-WinEvent -LogName $channel -MaxEvents 1
    try { $marker=[long]$before.RecordId } finally { $before.Dispose() }
    $id=[guid]::NewGuid().ToString('N')
    $dir=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) "DefenderTest_$id"
    $owned=New-Item -ItemType Directory -Path $dir
    $target=Join-Path $dir 'eicar.com.txt'
    $stage='test file creation'
    $since=[datetimeoffset]::UtcNow
    try { [IO.File]::WriteAllBytes($target,$bytes) }
    catch [IO.IOException] { } # Defender can block a write. Only linked events count.
    catch [UnauthorizedAccessException] { }
    $stage='Defender event verification'
    $requested=$false
    $timer=[Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Seconds 2
        $result=& $module {
            param($marker,$since,$target)
            $events=@(Read-DefenderDetections -AfterRecord $marker -ExpectedPath $target -Limit 100)
            Get-DefenderTestResult $events $marker $since
        } $marker $since $target
        if ($result.Verdict -eq 'Detection and response' -and -not [IO.File]::Exists($target)) { break }
        if ($ScanIfPresent -and -not $requested -and $timer.Elapsed.TotalSeconds -ge 10 -and [IO.File]::Exists($target)) {
            $stage='custom scan of the test directory'
            if ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Test directory changed.' }
            $requested=$true
            Write-Host 'Test file still present. Requesting the separate on-demand control.'
            Start-MpScan -ScanType CustomScan -ScanPath $dir -ErrorAction Stop | Out-Null
            $stage='Defender event verification'
        }
    } while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    $stage='independent event query'
    $recent=@(Get-WinEvent -FilterHashtable @{LogName=$channel;Id=1000,1001,1002,1116,1117,1118,1119;StartTime=$since.LocalDateTime} -MaxEvents 500 -ErrorAction SilentlyContinue |
        Where-Object { $_.RecordId -gt $marker -and $_.ProviderName -eq 'Microsoft-Windows-Windows Defender' })
    $ids=@($recent | Group-Object Id | ForEach-Object { $_.Name+'='+$_.Count })
    $scoped=@($recent | Where-Object { $_.Id -in 1116,1117 -and $_.ToXml().Contains($id) })
    Write-Host "Operational events $($ids -join ', '). Test directory detections/actions=$($scoped.Count), custom scan requested=$requested, test file present=$([IO.File]::Exists($target))."
    $recordIds=@($scoped | ForEach-Object RecordId)
    foreach ($event in $recent) { $event.Dispose() }
    if ($result.Verdict -ne 'Detection and response' -or [IO.File]::Exists($target)) {
        $totals=& $module {
            param($marker)
            $all=@(Read-DefenderDetections -AfterRecord $marker)
            $test=@($all | Where-Object Threat -Match '\bEICAR')
            "New events=$($all.Count), EICAR records=$($test.Count), IDs present=$(@($test | Where-Object DetectionId).Count)"
        } $marker
        Write-Host "Inconclusive. $totals. Exact-path check=$($result.Verdict)."
        throw 'Missing linked evidence or file still present.'
    }
    $first=$result.Detection.Record
    $last=$result.Action.Record
    if ($first -notin $recordIds -or $last -notin $recordIds) { throw 'Independent query did not match both records.' }
    $pair=$result.Detection.DetectionId
    Write-Host '[PASS] EICAR detection 1116 and protective action 1117 linked by GUID, exact path and fresh records. File absent before cleanup.'

    $stage='endpoint report'
    $report=Export-MsDefenderDiagnostics -OutputPath $dir -Detailed -Limit 50 -WarningAction SilentlyContinue
    $live=Get-Content -LiteralPath $report.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
    $stage='filtered event log export'
    $file=Join-Path $dir 'WindowsDefenderOperational.evtx'
    $query="*[System[(EventRecordID=$first or EventRecordID=$last)]]"
    & (Join-Path ([Environment]::SystemDirectory) 'wevtutil.exe') epl $channel $file "/q:$query" *> $null
    if ($LASTEXITCODE) { throw 'Event export failed.' }
    $stage='event ZIP replay'
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=Join-Path $dir 'events.zip'
    $zip=[IO.Compression.ZipFile]::Open($archive,[IO.Compression.ZipArchiveMode]::Create)
    try { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$file,'EventLogs/WindowsDefenderOperational.evtx') }
    finally { $zip.Dispose() }
    $report2=Import-MsDefenderSupportBundle -Path $archive -OutputPath $dir -WarningAction SilentlyContinue
    $offline=Get-Content -LiteralPath $report2.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($offline.SupportBundle.Events.Count -ne 2) { throw 'Expected both exported records.' }
    foreach ($source in 'Endpoint','SupportBundle') {
        $stage="$source report verification"
        if ($source -eq 'Endpoint') { $records=$live.Endpoint.Detections;$page=$report.HtmlReport }
        else { $records=$offline.SupportBundle.Detections;$page=$report2.HtmlReport }
        $linked=@($records | Where-Object { $_.DetectionId -eq $pair -and $_.Record -in $first,$last })
        $html=[IO.File]::ReadAllText($page)
        if ($linked.Count -ne 2 -or $linked.Id -notcontains 1116 -or $linked.Id -notcontains 1117 -or
            $linked.Outcome -notcontains 'Protective action recorded' -or -not $html.Contains($pair)) {
            throw 'Linked detection evidence missing from report.'
        }
        Write-Host "[PASS] Detection and response preserved in $source JSON and HTML."
    }
} catch {
    $info=$_.Exception.GetBaseException().GetType().Name
    throw "Detection test failed during $stage at line $($_.InvocationInfo.ScriptLineNumber) ($info). Raw evidence kept local."
} finally {
    if ($owned -and (Test-Path -LiteralPath $owned.FullName)) {
        if ((Get-Item -LiteralPath $owned.FullName -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Temporary directory replaced. Cleanup stopped.' }
        Remove-Item -LiteralPath $owned.FullName -Recurse -Force
    }
}
Write-Host '[PASS] EICAR validation directory removed. Defender log history left intact.'
