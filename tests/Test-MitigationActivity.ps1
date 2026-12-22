#Requires -Version 5.1
# No native log access. The fake reader exercises the same limit and disposal paths.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
[void][IO.Directory]::CreateDirectory($OutputRoot)
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Mitigation([bool]$Pass,[string]$Name) {
        if (-not $Pass) {throw "Mitigation activity failed for $Name"}
        $checks.Add($Name)
    }
    function New-MockRecord([int]$Id,[string]$Path='C:\private-profile\Editor.exe',[int]$Version=0) {
        $mode=if ($Id -in 13..24) { 'UserMode' } else { 'KernelMode' }
        $event=[pscustomobject]@{
            ProviderName='Microsoft-Windows-Security-Mitigations';LogName="Microsoft-Windows-Security-Mitigations/$mode"
            Id=$Id;RecordId=[long]($Id+50);Version=$Version;MachineName='private-source';Disposed=$false
            TimeCreated=[datetimeoffset]::Parse('2026-03-15T12:00:00Z').AddSeconds($Id).UtcDateTime
            Xml="<Event><EventData><Data Name='ProcessPath'>$Path</Data><Data Name='ProcessCommandLine'>hidden-token</Data>
                <Data Name='ModuleFullPath'>C:\private-data\hidden.dll</Data></EventData></Event>"
        }
        $event | Add-Member ScriptMethod ToXml { $this.Xml }
        $event | Add-Member ScriptMethod Dispose { $this.Disposed=$true }
        $event
    }
    function New-MockReader($Batch) {
        $reader=[pscustomobject]@{Queue=[Collections.Queue]::new([object[]]$Batch)}
        $reader | Add-Member ScriptMethod ReadEvent { if ($this.Queue.Count) {return $this.Queue.Dequeue()} }
        $reader
    }
    $label='Events/Kernel.evtx'
    foreach ($id in 1..36) {
        $record=ConvertFrom-MitigationEvent (New-MockRecord $id) $label
        $expected=if ($id -in 25,33) {'Continue'} elseif ($id -in 26,34) {'Termination'} elseif ($id%2) {'Audit'} else {'Block'}
        Confirm-Mitigation ($record.Outcome -eq $expected -and $record.Mitigation -ne 'Unknown') "Windows event $id"
    }
    $known=ConvertFrom-MitigationEvent (New-MockRecord 12) $label
    Confirm-Mitigation ($known.Image -ceq 'Editor.exe' -and $known.Mitigation -eq 'Code integrity guard' -and $known.Channel -eq 'KernelMode') 'executable basename and mitigation'
    Confirm-Mitigation ($known.Record -eq 62 -and $known.Timestamp -ceq '2026-03-15T12:00:12.0000000Z' -and $known.Log -eq $label) 'record provenance'
    $wrong=New-MockRecord 10
    $wrong.ProviderName='Different provider'
    Confirm-Mitigation ($null -eq (ConvertFrom-MitigationEvent $wrong $label)) 'another provider using the same ID'
    $wrong=New-MockRecord 10
    $wrong.LogName='System'
    Confirm-Mitigation ($null -eq (ConvertFrom-MitigationEvent $wrong $label)) 'another channel'
    $other=New-MockRecord 12
    $other.LogName='Microsoft-Windows-Security-Mitigations/UserMode'
    foreach ($novel in $other,(New-MockRecord 12 -Version 3),(New-MockRecord 37)) {
        $unmapped=ConvertFrom-MitigationEvent $novel $label
        Confirm-Mitigation ($unmapped.Outcome -eq 'Unmapped' -and -not $unmapped.Image) 'unsupported channel, version or ID has no implied verdict'
    }
    foreach ($path in '','hidden-token','C:\path\editor.exe --hidden-token','C:\path\&lt;img&gt;.exe',('x'*160+'.exe')) {
        Confirm-Mitigation (-not (ConvertFrom-MitigationEvent (New-MockRecord 9 $path) $label).Image) 'reject unexpected names'
    }
    $invalid=New-MockRecord 11
    $invalid.RecordId=0
    $dtd=New-MockRecord 10
    $dtd.Xml='<!DOCTYPE root [<!ENTITY x "x">]><Event/>'
    $two=New-MockRecord 8
    $two.Xml=$two.Xml.Replace('</EventData>',"<Data Name='ProcessPath'>Private.exe</Data></EventData>")
    $rows=@((New-MockRecord 25 -Version 2),(New-MockRecord 12),(New-MockRecord 11),(New-MockRecord 10 'C:\Tools\Other.exe'),(New-MockRecord 37),$invalid,$dtd,$two,$wrong,(New-MockRecord 2))
    $partial=Read-MitigationEventSlice (New-MockReader $rows) $label 9
    Confirm-Mitigation ($partial.Selection.Limited -and $partial.Selection.Rejected -eq 4 -and $partial.Selection.Returned -eq 5) 'reject bad metadata and invalid XML within a bounded read'
    Confirm-Mitigation (-not @($rows|Where-Object {-not $_.Disposed}).Count) 'dispose all records, including the lookahead'
    $rest=Read-MitigationEventSlice (New-MockReader @((New-MockRecord 19))) 'Events/User.evtx' 1
    Confirm-Mitigation (-not $rest.Selection.Limited) 'an exact limit may have no further events'
    $review=Get-MitigationEventReview @($partial,$rest)
    Confirm-Mitigation ($review.Records -eq 6 -and $review.Selections.Count -eq 2 -and $review.Limited -and $review.Rejected -eq 4) 'summary scope'
    Confirm-Mitigation ($review.Blocked -eq 2 -and $review.Audited -eq 2 -and $review.Continued -eq 1 -and $review.Unmapped -eq 1 -and $review.Terminations -eq 0) 'separate results'
    Confirm-Mitigation ($review.Rows[0].Id -eq 37 -and $review.Rows[1].Id -eq 25 -and $review.Rows[2].Id -eq 19) 'UTC ordering across logs'
    Confirm-Mitigation (($review | ConvertTo-Json -Depth 10) -notmatch 'hidden|private|CommandLine|<Data|ModuleFullPath') 'no command lines, module paths or directories'
    $limited=Read-MitigationEventSlice (New-MockReader @((New-MockRecord 10))) $label 0
    Confirm-Mitigation ($limited.Selection.Limited -and -not $limited.Selection.Returned) 'exhausted global budget'
    $policy=@{Applications=2;Settings=@(
        @{Application='EDITOR.EXE';Scope='Application';Mitigation='DEP';Setting='Enable';Value=$true;Line=8;Status='Reported'},
        @{Application='C:\Tools\Editor.exe';Scope='Application';Mitigation='DEP';Setting='OverrideDEP';Value=$true;Line=10;Status='Reported'})}
    $sample=[pscustomobject]@{ReportMetadata=@{Kind='Support';BundleType='EVTX';GeneratedAt='2026-03-15 12:01:00';Demo=$true}
        SupportBundle=@{Files=@(@{File=$label;Status='Truncated';Parser='Event log'});MitigationActivity=$review}
        CABIntelligence=@{MitigationPolicy=$policy};PerformanceImpactTable=@()}
    $folder=Join-Path $Root ('mitigations-'+[guid]::NewGuid().ToString('N'))
    $saved=Save-DefenderReport $sample $folder 'Mitigations'
    Copy-Item -LiteralPath $saved.HtmlReport -Destination (Join-Path $Root 'mitigation-activity.html') -Force
    $endpoint=[pscustomobject]@{ReportMetadata=@{Kind='Diagnostics';Demo=$true};Endpoint=@{Detailed=$true;MitigationActivity=$review};PerformanceImpactTable=@()}
    Write-DefenderDashboard -Reports @($endpoint) -OutputPath (Join-Path $Root 'mitigation-endpoint.html') -Force | Out-Null
    $redacted=Join-Path $folder 'share.html'
    $denied=$false
    try {Export-MsDefenderDashboard -ReportPath $saved.JsonReport -OutputPath $redacted -Redact -Force | Out-Null}
    catch { $denied=$_.Exception.Message -like '*no redacted performance view*' }
    Confirm-Mitigation ($denied -and -not (Test-Path -LiteralPath $redacted)) 'support evidence cannot be shared as a redacted report'
    $book=Export-MsDefenderWorkbook -ReportPath $saved.JsonReport -OutputPath (Join-Path $folder 'activity.xlsx')
    $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        function Read-ActivitySheet([string]$Path) {
            $reader=[IO.StreamReader]::new($archive.GetEntry($Path).Open())
            try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        $names=@((Read-ActivitySheet 'xl/workbook.xml').workbook.sheets.sheet.name)
        foreach ($name in 'MitigationEvents','MitigationCoverage') {
            $sheetNo=[array]::IndexOf($names,$name)+1
            Confirm-Mitigation ($sheetNo -gt 0) "include $name"
            $sheet=Read-ActivitySheet "xl/worksheets/sheet$sheetNo.xml"
            $n=if ($name -eq 'MitigationEvents') {6} else {2}
            Confirm-Mitigation ($sheet.worksheet.sheetData.row.Count -eq 1+$n) "all $name rows"
        }
    } finally { $archive.Dispose() }
    Write-Host "[PASS] $($checks.Count) mitigation provider, event outcome, provenance and privacy checks."
} $OutputRoot
