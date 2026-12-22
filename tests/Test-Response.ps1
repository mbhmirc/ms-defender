#Requires -Version 5.1
# Synthetic event XML and service records. The only reader is replaced in module scope.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('response-test-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-Response([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Response review failed for $Case"}
    $script:checks++
}
function New-ResponseRecord($Id,$Threat=9007199254740993L,$ErrorCode=0,$Status=3,$Execution=1) {
    [pscustomobject]@{
        DetectionID=$Id;ThreatID=$Threat;ActionSuccess=$true;AdditionalActionsBitMask=0
        CleaningActionID=2;CurrentThreatExecutionStatusID=$Execution;ThreatStatusID=$Status
        ThreatStatusErrorCode=$ErrorCode;DetectionSourceTypeID=3
        InitialDetectionTime=[datetime]::new(2026,1,1,0,0,1,[DateTimeKind]::Utc)
        LastThreatStatusChangeTime=[datetime]::new(2026,1,1,0,0,4,[DateTimeKind]::Utc)
        RemediationTime=[datetime]::new(2026,1,1,0,0,5,[DateTimeKind]::Utc)
        Resources=@('private-source');DomainUser='private-account';ProcessName='private-source'
    }
}
function New-ResponseEvent($Key,$Number,$Record,$Milliseconds,$ErrorCode='0x00000000',$Action=2,$Threat='9007199254740993',$Label='EICAR_Test') {
    $fixture=[pscustomobject]@{
        Id=$Number;RecordId=[long]$Record;TimeCreated=([datetime]::new(2026,1,1,0,0,0,[DateTimeKind]::Utc)).AddMilliseconds($Milliseconds)
        ProviderName='Microsoft-Windows-Windows Defender'
        Xml=('<Event><EventData><Data Name="Detection ID">'+$Key+'</Data><Data Name="Action ID">'+$Action+
            '</Data><Data Name="Threat ID">'+$Threat+'</Data><Data Name="Threat Name">'+$Label+
            '</Data><Data Name="Error Code">'+$ErrorCode+'</Data><Data Name="Path">private-source</Data>'+
            '<Data Name="Action Name">private-localized-text</Data></EventData></Event>')
    }
    $fixture | Add-Member ScriptMethod ToXml { $this.Xml }
    return $fixture
}
function Invoke-ResponseFixture($Samples,[int]$Limit=300,[string]$Destination=$dir) {
    & $module {
        param($Data,$Maximum,$Where)
        function Read-DefenderResponseSource([string]$Kind,[int]$Limit) {
            if ($Data.Fail -contains $Kind) {throw 'private-failure'}
            foreach ($item in $Data[$Kind]) {
                if ($Kind -eq 'Events') {ConvertFrom-DefenderDetection $item -ResponseReview}
                else { $item }
            }
        }
        Get-MsDefenderResponseReview -OutputPath $Where -Limit $Maximum
    } $Samples $Limit $Destination
}
function Get-ResponseFixture($Result) {
    return ([IO.File]::ReadAllText($Result.JsonReport)|ConvertFrom-Json).ResponseHistory
}
$g=@(1..10|ForEach-Object {'00000000-0000-4000-abcd-'+$_.ToString('D12')})
$large='9007199254740993'
$threat=[pscustomobject]@{ThreatID=[long]$large;IsActive=$false;DidThreatExecute=$true;SeverityID=4;ThreatName='private-class';Resources=@('private-source')}
$inactive=[pscustomobject]@{ThreatID=5;IsActive=$true;DidThreatExecute=$false;SeverityID=2;ThreatName='EICAR_Test';Resources=@('private-source')}
$rows=@(
    New-ResponseRecord ('{'+$g[0].ToUpperInvariant()+'}')
    New-ResponseRecord $g[1] $large -2142207965 103
    New-ResponseRecord $g[2]
    New-ResponseRecord $g[3]
    New-ResponseRecord $g[4]
    New-ResponseRecord $g[5]
    New-ResponseRecord $g[5]
    New-ResponseRecord $g[6]
    New-ResponseRecord $g[7]
    New-ResponseRecord $g[8]
    New-ResponseRecord 'malformed'
    New-ResponseRecord ([guid]::Empty)
)
$rows[2].AdditionalActionsBitMask=32796
$rows[3].ActionSuccess=$false
$rows[4].CurrentThreatExecutionStatusID=3
$rows[8].ThreatStatusErrorCode=$null
$rows[9].ActionSuccess='false'
$events=@(
    New-ResponseEvent $g[0] 1116 9007199254740993L 250
    New-ResponseEvent $g[0] 1116 9007199254740995L 1000
    New-ResponseEvent $g[0] 1117 9007199254740996L 2250
    New-ResponseEvent $g[1] 1116 7 1250
    New-ResponseEvent $g[1] 1117 9 2500 '0x80508023'
    New-ResponseEvent $g[2] 1116 10 1510
    New-ResponseEvent $g[2] 1117 11 1510
    New-ResponseEvent $g[3] 1116 12 2000
    New-ResponseEvent $g[3] 1118 13 3000
    New-ResponseEvent $g[3] 1117 14 3100
    New-ResponseEvent $g[4] 1117 15 3000
    New-ResponseEvent $g[4] 1116 16 4500
    New-ResponseEvent $g[5] 1116 17 3000
    New-ResponseEvent $g[5] 1117 18 3050
    New-ResponseEvent $g[6] 1116 19 4000
    New-ResponseEvent $g[6] 1117 20 3000
    New-ResponseEvent $g[7] 1116 21 4100
    New-ResponseEvent $g[7] 1117 22 5100 '0x0' 2 '9007199254740992'
    New-ResponseEvent $g[8] 1116 23 5000
    New-ResponseEvent $g[9] 1119 24 6000
    New-ResponseEvent 'bad' 1116 25 5000
    New-ResponseEvent '' 1117 26 6000
)
$fixture=@{Fail=@();Detections=$rows;Events=@($events|Sort-Object RecordId -Descending);Threats=@($threat,$inactive)}
$result=Invoke-ResponseFixture $fixture
$r=Get-ResponseFixture $result
foreach ($file in $result.JsonReport,$result.HtmlReport) {
    Confirm-Response ([IO.File]::ReadAllText($file) -notmatch 'private-(source|failure|localized|account|class)') 'only selected fields'
}
$s=$r.Summary
Confirm-Response ($s.Detections -eq 12 -and $s.Events -eq 22 -and $s.Threats -eq 2) 'input counts'
Confirm-Response ($s.Cases -eq 10 -and $s.MissingRecordIds -eq 2 -and $s.MissingEventIds -eq 2) 'no joins on missing IDs'
Confirm-Response ($s.Blocked -eq 11 -and $s.ActiveReported -eq 1 -and $s.ExecutionReported -eq 1) 'scope of execution and active flags'
Confirm-Response ($s.SuccessWithError -eq 1 -and $s.FollowUp -eq 1 -and $s.EventErrors -eq 3) 'report contradictions, follow-up and all errors'
Confirm-Response ($s.Corroborated -eq 1 -and $s.Review -eq 9) 'only unambiguous exact matches'
Confirm-Response ($r.Detections[0].ThreatId -is [string] -and $r.Detections[0].ThreatId -ceq $large) 'integer over JS safe range'
Confirm-Response ($r.Detections[1].ErrorCode -ceq '0x80508023' -and $r.Detections[1].Success -eq $true) 'signed result normalized'
Confirm-Response ($null -eq $r.Detections[8].ErrorCode -and $null -eq $r.Detections[9].Success) 'absent codes and non-boolean flag'
Confirm-Response ($r.Detections[2].Additional -ceq '0x0000801C') 'follow-up flags preserved'
Confirm-Response ($r.Threats[0].Active -eq $false -and $r.Threats[0].ExecutionReported -and $r.Threats[0].Label -eq 'Other label') 'threat summary remains separate'
Confirm-Response (-not $r.Detections[0].PSObject.Properties['ExecutionReported']) 'never copy a threat flag to a detection'
$cases=@{}
foreach ($item in $r.Cases) { $cases.Add($item.DetectionId,$item) }
$c=$cases[$g[0]]
Confirm-Response ($c.Assessment -ceq 'Corroborated' -and $c.Detections -eq 2 -and $c.Link -ceq 'Paired' -and $c.DelayMs -eq '1250.0000') 'last repeated detection paired'
Confirm-Response ($c.DetectionRecord -ceq '9007199254740995' -and $c.ActionRecord -ceq '9007199254740996') 'full precision record identifiers'
Confirm-Response ($cases[$g[1]].Assessment -eq 'Conflicting results' -and $cases[$g[1]].EventErrors -eq 1) 'error wins over success flag'
Confirm-Response ($cases[$g[2]].Assessment -eq 'Follow-up indicated' -and $cases[$g[2]].DelayMs -eq '0.0000') 'zero duration retained'
Confirm-Response ($cases[$g[3]].Assessment -eq 'Action error' -and $cases[$g[3]].Responses -eq 2) 'earlier error retained'
foreach ($i in 4,6,7,8,9) { Confirm-Response ($null -eq $cases[$g[$i]].DelayMs) "no interval for $i" }
Confirm-Response ($cases[$g[4]].Link -eq 'Ordering conflict' -and $cases[$g[6]].Link -eq 'Ordering conflict') 'clock or record inversion'
Confirm-Response ($cases[$g[5]].Assessment -eq 'Ambiguous records' -and $cases[$g[5]].Records -eq 2) 'duplicate records not resolved arbitrarily'
Confirm-Response ($cases[$g[7]].Link -eq 'Identity conflict' -and $null -eq $cases[$g[7]].ThreatId) 'mismatched threat identifiers'
Confirm-Response ($cases[$g[8]].Link -eq 'Detection only' -and $cases[$g[9]].Link -eq 'Action only') 'unpaired events'
Copy-Item -LiteralPath $result.JsonReport -Destination (Join-Path $OutputRoot 'response.json') -Force
Copy-Item -LiteralPath $result.HtmlReport -Destination (Join-Path $OutputRoot 'response.html') -Force
$few=Invoke-ResponseFixture $fixture 2
$f=Get-ResponseFixture $few
Confirm-Response ($f.Coverage.Events -eq 'Limited' -and $f.Coverage.Detections -eq 'Limited' -and $f.Coverage.Threats -eq 'Available') 'exact cap vs overflow'
Confirm-Response ($f.Summary.Events -eq 2 -and $f.Summary.Detections -eq 2 -and $f.Summary.Corroborated -eq 0) 'no joins across samples'
Confirm-Response ($f.Cases[0].Link -eq 'Paired' -and $f.Cases[0].Assessment -eq 'Limited history') 'truncated history cannot confirm an action'
Confirm-Response ($f.Cases[1].Link -eq 'No events') 'service evidence only'
$fixture.Fail=@('Detections','Events')
$partial=Invoke-ResponseFixture $fixture
$f=Get-ResponseFixture $partial
Confirm-Response ($f.Coverage.Events -eq 'Unavailable' -and $f.Coverage.Detections -eq 'Unavailable' -and $f.Coverage.Threats -eq 'Available') 'separate provider errors'
Confirm-Response ($f.Summary.Cases -eq 0 -and $f.Summary.ActiveReported -eq 1) 'preserve available evidence'
Confirm-Response ([IO.File]::ReadAllText($partial.JsonReport) -notmatch 'private-failure') 'no provider messages'
Copy-Item -LiteralPath $partial.HtmlReport -Destination (Join-Path $OutputRoot 'response-partial.html') -Force
$none=Get-ResponseFixture (Invoke-ResponseFixture @{Fail=@();Detections=@();Threats=@();Events=@()})
Confirm-Response ($none.Coverage.Events -eq 'Available' -and $none.Summary.Events -eq 0 -and $none.Summary.Cases -eq 0) 'available but empty'
if ($env:OS -eq 'Windows_NT') {
    $rejected=$false
    try { Invoke-ResponseFixture $fixture 1 $PSScriptRoot|Out-Null } catch { $rejected=$_.Exception.Message -like '*blocked directories*' }
    Confirm-Response $rejected 'no live output to repository'
}
# A corrupt log item cannot erase an independent service record. Keep the
# other valid items even when a log query fails after returning usable data.
$basic=@{Fail=@();Detections=@($rows[0]);Threats=@($threat);Events=@($events[2],$events[1],$events[0])}
$time=$events[0].TimeCreated
foreach ($badTime in @($null,[datetime]::SpecifyKind($time,[DateTimeKind]::Unspecified))) {
    $events[0].TimeCreated=$badTime
    $f=Get-ResponseFixture (Invoke-ResponseFixture $basic)
    Confirm-Response ($f.Coverage.Events -eq 'Partial' -and $f.Coverage.SkippedEvents -eq 1 -and $f.Summary.Events -eq 2) 'partial time'
    Confirm-Response ($f.Summary.Detections -eq 1 -and $f.Summary.Threats -eq 1 -and $f.Summary.Corroborated -eq 0) 'other evidence intact'
}
$events[0].TimeCreated=$time
$number=$events[0].RecordId
foreach ($badNumber in @($null,0,$events[1].RecordId,$events[2].RecordId)) {
    $events[0].RecordId=$badNumber
    $f=Get-ResponseFixture (Invoke-ResponseFixture $basic)
    Confirm-Response ($f.Coverage.Events -eq 'Partial' -and $f.Summary.Events -eq 2 -and $f.Summary.Corroborated -eq 0) 'invalid or repeated record'
}
$events[0].RecordId=$number
$xml=$events[0].Xml
$events[0].Xml='<invalid>'
$f=Get-ResponseFixture (Invoke-ResponseFixture $basic)
Confirm-Response ($f.Coverage.Events -in 'Partial','Interrupted' -and $f.Summary.Events -eq 2 -and $f.Summary.Corroborated -eq 0) 'provider stops midstream'
$events[0].Xml=$xml
$stamp=$rows[0].InitialDetectionTime
$rows[0].InitialDetectionTime=$stamp.AddDays(1)
$f=Get-ResponseFixture (Invoke-ResponseFixture $basic)
Confirm-Response ($f.Cases[0].ClockConflict -and $f.Summary.ClockConflicts -eq 1 -and $f.Summary.Corroborated -eq 0) 'service remediation before detection'
$rows[0].InitialDetectionTime=$stamp
$eventTime=$events[2].TimeCreated
$events[2].TimeCreated=[datetime]::UtcNow.AddDays(2)
$f=Get-ResponseFixture (Invoke-ResponseFixture $basic)
Confirm-Response ($f.Cases[0].ClockConflict -and $f.Summary.Corroborated -eq 0 -and $null -eq $f.Cases[0].DelayMs) 'log after capture'
$events[2].TimeCreated=$eventTime
$xml=$events[1].Xml
$events[1].Xml=$xml.Replace('0x00000000','0x80508023')
$disputed=Invoke-ResponseFixture $basic
$f=Get-ResponseFixture $disputed
Confirm-Response ($f.Summary.DetectionErrors -eq 1 -and $f.Summary.EventErrors -eq 0 -and $f.Cases[0].DetectionErrors -eq 1 -and $f.Summary.Corroborated -eq 0) 'detection-side error'
Copy-Item -LiteralPath $disputed.HtmlReport -Destination (Join-Path $OutputRoot 'response-error.html') -Force
$events[1].Xml=$xml
# Join by the full decimal identifier, even for adjacent numbers that
# JavaScript cannot represent as distinct doubles. Use one case per GUID.
$second='9007199254740992'
$active=[pscustomobject]@{ThreatID=[long]$large;IsActive=$true;DidThreatExecute=$true;SeverityID=5;ThreatName='sample'}
$safe=[pscustomobject]@{ThreatID=[long]$second;IsActive=$false;DidThreatExecute=$false;SeverityID=2;ThreatName='EICAR_Test'}
$both=[pscustomobject]@{ThreatID=3;IsActive=$false;DidThreatExecute=$true;SeverityID=4;ThreatName='sample'}
$more=[pscustomobject]@{ThreatID=3;IsActive=$true;DidThreatExecute=$null;SeverityID=4;ThreatName='sample'}
$noneFlag=[pscustomobject]@{ThreatID=4;IsActive=$null;DidThreatExecute=$null;SeverityID=3;ThreatName='sample'}
$unidentified=[pscustomobject]@{ThreatID=$null;IsActive=$true;DidThreatExecute=$false;SeverityID=3;ThreatName='sample'}
$recordSet=@(
    New-ResponseRecord $g[0]
    New-ResponseRecord $g[1] $large -2142207965 103
    New-ResponseRecord $g[2] $large 0 1
    New-ResponseRecord $g[3] $second 0 1
    New-ResponseRecord $g[4] 8 0 1
    New-ResponseRecord $g[5] $large 0 1
    New-ResponseRecord $g[6] $large 0 1
    New-ResponseRecord $g[7] $large 0 1
    New-ResponseRecord $g[7] $large 0 1
)
foreach ($t in $recordSet[2..8]) { $t.CleaningActionID=9;$t.RemediationTime=$null }
$timeline=@(
    New-ResponseEvent $g[0] 1116 1 1 -Label 'sample'
    New-ResponseEvent $g[0] 1116 2 2 -Label 'sample'
    New-ResponseEvent $g[0] 1117 3 3 -Label 'sample'
    New-ResponseEvent $g[1] 1116 4 2000 -Label 'sample'
    New-ResponseEvent $g[1] 1117 5 3000 -Label 'sample'
    New-ResponseEvent $g[2] 1116 6 4000 -Label 'sample'
    New-ResponseEvent $g[3] 1116 7 5000 -Threat $second
    New-ResponseEvent $g[5] 1116 8 6000 -Threat $second
    New-ResponseEvent $g[6] 1116 9 7000 -Threat '' -Label 'sample'
    New-ResponseEvent $g[7] 1116 10 8000 -Label 'sample'
)
$activityFixture=@{Fail=@();Threats=@($active,$safe,$both,$more,$noneFlag,$unidentified)
    Detections=$recordSet;Events=@($timeline|Sort-Object RecordId -Descending)}
$activity=Invoke-ResponseFixture $activityFixture
$asRead=& $module { param($Path) (Read-DefenderReport $Path).ResponseHistory } $activity.JsonReport
$byThreat=@{}
foreach ($item in $asRead.Activity) { $byThreat.Add($item.ThreatId,$item) }
Confirm-Response ($byThreat.Count -eq 5 -and $asRead.Summary.ActiveReported -eq 3) 'preserve unidentified summary without inventing a link'
$hot=$byThreat[$large]
Confirm-Response ($hot.Flag -ceq 'Active' -and $hot.Summaries -eq 1 -and $hot.ActiveFlags -eq 1 -and $hot.ExecutionFlags -eq 1) 'active summary linked by full ID'
Confirm-Response ($hot.Cases -eq 4 -and $hot.Blocked -eq 3 -and $hot.Corroborated -eq 1 -and $hot.Conflicts -eq 1) 'one case per detection and one blocked count per unique service row'
Confirm-Response ($hot.DetectionEvents -eq 5 -and $hot.ActionEvents -eq 2 -and $hot.NoActionEvents -eq 2 -and
    $hot.DetectedWithoutAction -eq 1) 'multiple service rows cannot create a single detected status'
Confirm-Response ($hot.FirstDetectionUtc -ceq '2026-01-01T00:00:00.0010000Z' -and
    $hot.LastDetectionUtc -ceq '2026-01-01T00:00:08.0000000Z' -and $hot.LastUnansweredUtc -ceq '2026-01-01T00:00:04.0000000Z') 'all 1116 events, including repetitions, in exact UTC order'
Confirm-Response ($byThreat[$second].Cases -eq 1 -and $byThreat[$second].Flag -ceq 'Inactive' -and $byThreat[$second].DetectedWithoutAction -eq 1) 'separate adjoining identifiers and conflicting evidence'
Confirm-Response ($byThreat['3'].Flag -ceq 'Mixed' -and $byThreat['3'].InactiveFlags -eq 1 -and $byThreat['3'].ActiveFlags -eq 1 -and $byThreat['3'].Cases -eq 0) 'contradictory threat summaries stay visible'
Confirm-Response ($byThreat['4'].Flag -ceq 'Unknown' -and $byThreat['4'].UnknownFlags -eq 1) 'unknown active flag'
Confirm-Response ($byThreat['8'].Flag -ceq 'No summary' -and $byThreat['8'].DetectedWithoutAction -eq 1 -and $null -eq $byThreat['8'].LastUnansweredUtc) 'service without history has no invented event clock'
Confirm-Response ($asRead.Cases.Count -eq 8 -and $asRead.Summary.Detections -eq 9) 'missing and conflicting IDs retained in source views'
$checkOriginal=& $module { param($Path) (Read-DefenderReport $Path).ResponseHistory } $result.JsonReport
Confirm-Response ($checkOriginal.Activity[0].ClockConflicts -eq 1) 'distinguish time conflict from missing action'
Copy-Item -LiteralPath $activity.HtmlReport -Destination (Join-Path $OutputRoot 'response-activity.html') -Force
$inputBody=[IO.File]::ReadAllText($activity.JsonReport)
$legacyPath=Join-Path $dir 'legacy.json'
$legacyPattern='(?s),\s*"Activity":\s*\[\s*(?:\{[^{}]*\}\s*,?\s*)*\]'
$prior=[regex]::Replace($inputBody,$legacyPattern,'')
Confirm-Response (-not $prior.Contains('"Activity"')) 'construct older input'
[IO.File]::WriteAllText($legacyPath,$prior)
$recreated=& $module { param($Path) (Read-DefenderReport $Path).ResponseHistory } $legacyPath
Confirm-Response ($recreated.Activity.Count -eq 5 -and $recreated.Activity[0].DetectedWithoutAction -eq 1) 'rebuild older reports'
$text=[IO.File]::ReadAllText($result.JsonReport)
function Refuse-Response([string]$Body,[string]$Case) {
    if ($text -ceq $Body) { throw "Response test failed to change $Case" }
    $bad=Join-Path $dir 'invalid.json'
    $dest=Join-Path $dir 'invalid.xlsx'
    [IO.File]::WriteAllText($bad,$Body)
    $blocked=$false
    try {Export-MsDefenderWorkbook -ReportPath $bad -OutputPath $dest|Out-Null}
    catch { $blocked=$_.Exception.Message -like '*Invalid response*' -or $_.Exception.Message -like '*Invalid Defender*' }
    Confirm-Response ($blocked -and -not [IO.File]::Exists($dest)) "block $Case"
}
foreach ($key in 'Kind','SchemaVersion','Success','Additional','DetectionId','SkippedEvents','ActiveReported','Active','Timestamp') {
    Refuse-Response $text.Replace(('"'+$key+'":'),('"'+$key.ToLowerInvariant()+'":')) "inconsistent casing of $key"
}
$invalidMeta=Join-Path $dir 'wrong-meta.json'
[IO.File]::WriteAllText($invalidMeta,$text.Replace('"Kind":','"kind":'))
$page=Join-Path $dir 'wrong-meta.html'
$blocked=$false
try {Export-MsDefenderDashboard -ReportPath $invalidMeta -OutputPath $page|Out-Null}
catch { $blocked=$_.Exception.Message -like '*Invalid response*' -or $_.Exception.Message -like '*Invalid Defender*' }
Confirm-Response ($blocked -and -not [IO.File]::Exists($page)) 'a missed metadata alias must not produce an unusable page'
$past=[regex]::Replace($text,'"(Started|Finished)Utc":"[^"]+"','"$1Utc":"2020-01-01T00:00:00.0000000Z"')
Refuse-Response $past 'all evidence after capture'
Refuse-Response $text.Replace('"Corroborated":1','"Corroborated":2') 'derived totals'
Refuse-Response $text.Replace('"DelayMs":"1250.0000"','"DelayMs":"1250.0001"') 'submillisecond discrepancy'
Refuse-Response $text.Replace('"Assessment":"Conflicting results"','"Assessment":"Corroborated"') 'unsupported corroboration'
Refuse-Response $inputBody.Replace('"DetectedWithoutAction":1','"DetectedWithoutAction":0') 'changed response count'
Refuse-Response $inputBody.Replace('"Flag":"Active"','"Flag":"Inactive"') 'hidden active status'
Refuse-Response $inputBody.Replace('"LastUnansweredUtc":"2026','"LastUnansweredUtc":"2024') 'backdated missing action'
Refuse-Response $inputBody.Replace('"Activity":','"Activity":[],"Activity":') 'repeated response summary'
Refuse-Response $text.Replace('"Active":false','"Active":true') 'threat status'
Refuse-Response $text.Replace('"Record":"9007199254740996"','"Record":"9007199254740995"') 'duplicate record'
Refuse-Response $text.Replace('"StatusId":103','"StatusId":256') 'out of range provider ID'
Refuse-Response $text.Replace('"ExecutionId":1','"ExecutionId":"1"') 'string as number'
Refuse-Response $text.Replace('"ThreatId":"9007199254740993"','"ThreatId":"18446744073709551616"') 'identifier overflow'
Refuse-Response $text.Replace('"Additional":','"Extra":"private","Additional":') 'extra provider fields'
Refuse-Response $text.Replace('"Additional":','"Additional":null,"Additional":') 'duplicate field'
Refuse-Response $text.Replace('"ResponseHistory":','"responsehistory":') 'section alias'
Refuse-Response $text.Replace('"Kind":"Response"','"Kind":"Performance"') 'wrong kind'
Refuse-Response $text.Replace('"Label":"EICAR label"','"Label":"private"') 'unrestricted name'
Refuse-Response $text.Replace('"DetectedUtc":"2026-01-01','"DetectedUtc":"2026-02-31') 'calendar date'
Refuse-Response $text.Replace('"Events":"Available"','"Events":"Unavailable"') 'false source status'
$blocked=$false
try {Export-MsDefenderWorkbook -ReportPath $result.JsonReport -OutputPath (Join-Path $dir 'alias.xlsx') -Redact|Out-Null}
catch { $blocked=$_.Exception.Message -like '*restricted data*' }
Confirm-Response $blocked 'no performance aliasing of private data'
$book=Export-MsDefenderWorkbook -ReportPath @($result.JsonReport,$partial.JsonReport,$few.JsonReport) -OutputPath (Join-Path $dir 'history.xlsx')
Confirm-Response ($book.Length -gt 0) 'open workbook'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
    try {$names=$reader.ReadToEnd()} finally { $reader.Dispose() }
    foreach ($name in 'ResponseSources','ResponseCounts','ResponseCases','ResponseRecords','ResponseEvents','ThreatSummaries','ThreatActivity') {
        Confirm-Response ($names.Contains('name="'+$name+'"')) "sheet $name"
    }
} finally { $archive.Dispose() }
Write-Host "[PASS] $checks response history checks."
