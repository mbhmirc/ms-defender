#Requires -Version 5.1
# Synthetic XML, no writes to the Windows event log.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
[void][IO.Directory]::CreateDirectory($OutputRoot)
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Event([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Event analysis failed for $Test"}
        $checks.Add($Test)
    }
    $link='246cdbc9-a4a0-4d7b-b341-7ab9190903b1'
    $other='aad7c9f8-a56d-47f6-a5b1-d6664fe834e3'
    $start=[datetimeoffset]::Parse('2026-03-15T12:00:00Z')
    function New-Example([int]$Id,[int]$Record,[string]$Guid=$link,[string]$Action='2',[string]$Failure='0x00000000') {
        $event=[pscustomobject]@{
            ProviderName='Microsoft-Windows-Windows Defender';LogName='Microsoft-Windows-Windows Defender/Operational'
            Id=$Id;RecordId=[long]$Record;MachineName='private-source';TimeCreated=$start.AddMilliseconds($Record*125).UtcDateTime
            Xml="<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>
                <Data Name='Scan ID'>{$Guid}</Data><Data Name='Scan Parameters Index'>3</Data>
                <Data Name='Detection ID'>{$Guid}</Data><Data Name='ID'>{$Guid}</Data>
                <Data Name='Action ID'>$Action</Data><Data Name='Action Name'>Quarantaene</Data>
                <Data Name='Threat Name'>Virus:DOS/EICAR_Test_File</Data><Data Name='Error Code'>$Failure</Data>
                <Data Name='Current security intelligence Version'>1.432.123.0</Data>
                <Data Name='Previous security intelligence Version'>1.432.122.0</Data>
                <Data Name='Current Engine Version'>1.1.10000.0</Data><Data Name='User'>secret-account</Data>
                <Data Name='Path'>C:\Private\demo.txt</Data><Data Name='Scan Resources'>C:\Private</Data>
                <Data Name='Old Value'>C:\Private\sample</Data><Data Name='New Value'>private-url</Data>
                </EventData></Event>"
        }
        $event | Add-Member ScriptMethod ToXml { $this.Xml }
        $event
    }
    function Project-Example($Event,[string]$Log='EventLogs/Defender.evtx') {
        ConvertFrom-DefenderActivity -Event $Event -Streams $sources -Log $Log
    }
    $sources=@{}
    $d=Project-Example (New-Example 1116 10)
    $a=Project-Example (New-Example 1117 12)
    $begin=Project-Example (New-Example 1000 2)
    $done=Project-Example (New-Example 1001 20)
    $stop=Project-Example (New-Example 1002 25 $other)
    $changed=Project-Example (New-Example 5007 26)
    $asr=Project-Example (New-Example 1121 27)
    $ok=Project-Example (New-Example 2000 28)
    $err=Project-Example (New-Example 2001 29 $link '2' '0x80240022')
    $events=@($a,$d,$done,$begin,$stop,$changed,$asr,$ok,$err)
    $review=Get-DefenderEventAnalysis -Rows $events
    Confirm-Event ($review.Incidents.Count -eq 3 -and $review.Events.Count -eq 7) 'separate correlated records and operational events'
    $response=$review.Incidents | Where-Object Kind -eq 'Detection'
    $scan=$review.Incidents | Where-Object Outcome -eq 'Completed'
    Confirm-Event ($response.Outcome -eq 'Protective action recorded' -and $response.ElapsedMs -eq 250) 'response by GUID and time, independent of display language'
    Confirm-Event ($response.StartRecord -eq 10 -and $response.EndRecord -eq 12 -and $response.Link -eq $link) 'linked records'
    Confirm-Event ($scan.Kind -eq 'Scan' -and $scan.ElapsedMs -eq 2250 -and $scan.StartId -eq 1000 -and $scan.EndId -eq 1001) 'scan ID is distinct even when equal to a detection GUID'
    Confirm-Event ($review.CompletedScans -eq 1 -and $review.ProtectiveResponses -eq 1 -and $review.Unpaired -eq 1) 'no inferred scan completion'
    Confirm-Event ($review.P95ResponseMs -eq 250 -and $review.Detections -eq 1) 'latency includes only linked responses'
    Confirm-Event ($changed.Area -eq 'Configuration' -and $asr.Area -eq 'ASR' -and $asr.RuleId -eq $link) 'structured events and rule identifier'
    Confirm-Event ($ok.Version -eq '1.432.123.0' -and $ok.PreviousVersion -eq '1.432.122.0' -and $err.ErrorCode -eq '0x80240022' -and $review.UpdateErrors -eq 1) 'signature changes and errors'
    Confirm-Event (($review | ConvertTo-Json -Depth 10) -notmatch 'secret-account|private|<Data|EventData') 'no host, path, resources, registry value, URL or account copied'
    $event=New-Example 1001 20
    $event.ProviderName='Other provider'
    Confirm-Event ($null -eq (Project-Example $event)) 'same event ID from a different provider'
    $event=New-Example 1001 20
    $event.LogName='System'
    Confirm-Event ($null -eq (Project-Example $event)) 'unrelated log'
    $event=New-Example 1001 20
    $event.MachineName='another-pc'
    $split=Get-DefenderEventAnalysis @($begin,(Project-Example $event))
    Confirm-Event ($split.CompletedScans -eq 0 -and $split.Unpaired -eq 2) 'no cross-device join in consolidated log'
    $split=Get-DefenderEventAnalysis @($d,(Project-Example (New-Example 1117 12) 'Other/Defender.evtx'))
    Confirm-Event ($split.ProtectiveResponses -eq 0 -and $split.Unpaired -eq 2) 'no cross-file join'
    $split=Get-DefenderEventAnalysis @($d,(Project-Example (New-Example 1117 12 $other)))
    Confirm-Event ($split.ProtectiveResponses -eq 0 -and $split.Unpaired -eq 2) 'unrelated action'
    $before=New-Example 1117 13
    $before.TimeCreated=$start.UtcDateTime
    foreach ($event in $before,(New-Example 1117 9),(New-Example 1117 10)) {
        $split=Get-DefenderEventAnalysis @($d,(Project-Example $event))
        Confirm-Event ($split.ProtectiveResponses -eq 0 -and $null -eq $split.P95ResponseMs) 'no action with an earlier timestamp or non-increasing record'
    }
    $none=Get-DefenderEventAnalysis @($d)
    Confirm-Event ($none.Incidents[0].Outcome -eq 'Detection only' -and $null -eq $none.Incidents[0].ElapsedMs) 'detection without response'
    $zero=Get-DefenderEventAnalysis @($begin,(Project-Example (New-Example 1001 8 ([guid]::Empty.ToString()))))
    Confirm-Event ($zero.CompletedScans -eq 0 -and $zero.Unpaired -eq 2) 'null identifier'
    $ambiguous=Get-DefenderEventAnalysis @($d,(Project-Example (New-Example 1116 11)),$a)
    Confirm-Event ($ambiguous.ProtectiveResponses -eq 0 -and $ambiguous.Incidents[0].Outcome -eq 'Ambiguous') 'multiple detection records'
    $multi=Get-DefenderEventAnalysis @($begin,$done,(Project-Example (New-Example 1002 21)))
    Confirm-Event ($multi.CompletedScans -eq 0 -and $multi.Incidents[0].Outcome -eq 'Ambiguous') 'conflicting scan completion and cancellation'
    $terminated=Get-DefenderEventAnalysis @($begin,(Project-Example (New-Example 1002 21)))
    Confirm-Event ($terminated.CompletedScans -eq 0 -and $terminated.Incidents[0].Outcome -eq 'Stopped') 'stopped scan'
    $failed=Project-Example (New-Example 1118 11)
    $retry=Get-DefenderEventAnalysis @($d,$failed,$a)
    Confirm-Event ($retry.Incidents[0].PriorErrors -eq 1 -and $retry.Incidents[0].Responses -eq 2 -and $retry.ProtectiveResponses -eq 1) 'latest action and prior failures'
    $allow=Project-Example (New-Example 1117 13 $link '6')
    $allowed=Get-DefenderEventAnalysis @($d,$a,$allow)
    Confirm-Event ($allowed.Incidents[0].Outcome -eq 'No remediation' -and $allowed.ProtectiveResponses -eq 0) 'allow takes precedence as latest action'
    $duplicate=New-Example 1000 4
    $duplicate.Xml=$duplicate.Xml.Replace('</EventData>',"<Data Name='ScanID'>$link</Data></EventData>")
    $reject=$false
    try {Project-Example $duplicate | Out-Null} catch {$reject=$true}
    Confirm-Event $reject 'repeated fields'
    $duplicate.Xml='<!DOCTYPE td [<!ENTITY example "test">]><Event/>'
    $reject=$false
    try {Project-Example $duplicate | Out-Null} catch {$reject=$true}
    Confirm-Event $reject 'DTDs rejected'
    $empty=Get-DefenderEventAnalysis -Rows @() -Truncated -Rejected 1
    Confirm-Event ($empty.Limited -and $empty.Rejected -eq 1 -and $empty.Incidents.Count -eq 0) 'partial evidence explicit'
    $who=New-Example 1117 14
    $who.MachineName=$null
    $nosource=Get-DefenderEventAnalysis @($d,(Project-Example $who))
    Confirm-Event ($nosource.ProtectiveResponses -eq 0 -and $nosource.Unpaired -eq 2) 'missing source cannot be joined'
    $collide=New-Example 1117 15
    $collide.LogName='Microsoft-Windows-Windows Defender/WHC'
    $otherChannel=Get-DefenderEventAnalysis @($d,(Project-Example $collide))
    Confirm-Event ($otherChannel.ProtectiveResponses -eq 0 -and $otherChannel.Unpaired -eq 2) 'different channels cannot be joined'
    $bundle=[pscustomobject]@{
        ReportMetadata=@{Kind='Support';BundleType='EVTX';GeneratedAt='2026-03-15 12:01:00';Demo=$true}
        SupportBundle=@{Files=@(@{File='EventLogs/Defender.evtx';Status='Analysed';Parser='Event log'});Detections=@($d,$a);Activity=$review}
        PerformanceImpactTable=@()
    }
    Write-DefenderDashboard -Reports @($bundle) -OutputPath (Join-Path $Root 'activity.html') -Force | Out-Null
    $dir=Join-Path $Root ('activity-'+[guid]::NewGuid().ToString('N'))
    $saved=Save-DefenderReport $bundle $dir 'Events'
    $book=Export-MsDefenderWorkbook -ReportPath $saved.JsonReport -OutputPath (Join-Path $dir 'events.xlsx')
    $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        function Read-EventSheet([string]$Path) {
            $reader=[IO.StreamReader]::new($archive.GetEntry($Path).Open())
            try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        $names=@((Read-EventSheet 'xl/workbook.xml').workbook.sheets.sheet.name)
        foreach ($name in 'LinkedEvents','OperationalEvents','Detections','UpdateHistory','UpdateFailures') {
            $sheetNo=[array]::IndexOf($names,$name)+1
            Confirm-Event ($sheetNo -gt 0) "include $name in workbook"
            $sheet=Read-EventSheet "xl/worksheets/sheet$sheetNo.xml"
            $n=switch ($name) {LinkedEvents {3} OperationalEvents {7} Detections {2} UpdateHistory {1} UpdateFailures {1}}
            Confirm-Event ($sheet.worksheet.sheetData.row.Count -eq 1+$n) "all $name rows"
        }
    } finally { $archive.Dispose() }
    Write-Host "[PASS] $($checks.Count) event projection, scan lifecycle and detection linkage checks."
} $OutputRoot
