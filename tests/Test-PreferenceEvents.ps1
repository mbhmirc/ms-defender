#Requires -Version 5.1
# Local event matching with a fully simulated log reader. Never open a live log.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('events-test-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Confirm-Timeline([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Preference timeline failed for $Case"}
    $checks.Add($Case)
}
function New-EventFixture($Channel,[int]$Record,[int]$Id,[int]$Offset,[hashtable]$Fields) {
    $defender=$Channel -eq 'Defender'
    $xml=@(foreach ($key in $Fields.Keys) {
        '<Data Name="'+$key+'">'+[Security.SecurityElement]::Escape([string]$Fields[$key])+'</Data>'
    })
    $evt=[pscustomobject]@{
        LogName=if ($defender) { 'Microsoft-Windows-Windows Defender/Operational' } else {'System'}
        ProviderName=if ($defender) {'Microsoft-Windows-Windows Defender'} else {'Microsoft-Windows-WindowsUpdateClient'}
        RecordId=[long]$Record;Id=$Id;TimeCreated=$base.UtcDateTime.AddSeconds($Offset)
        Xml='<Event><EventData>'+($xml -join '')+'</EventData></Event>'
    }
    $evt|Add-Member ScriptMethod ToXml { $this.Xml }
    $evt|Add-Member ScriptMethod Dispose {}
    $evt
}
$base=[datetimeoffset]::Parse('2026-03-29T00:55:00.0000000+00:00')
$before=Join-Path $dir 'before.json'
$after=Join-Path $dir 'after.json'
foreach ($i in 0..1) {
    $raw=[pscustomobject]@{
        When=$base.AddMinutes(10*$i).ToString('o')
        Defender=[pscustomobject]@{
            AMRunningMode='Normal';AntivirusEnabled=$true;AMServiceEnabled=$true;RealTimeProtectionEnabled=$true
            OnAccessProtectionEnabled=$true;BehaviorMonitorEnabled=$true;IoavProtectionEnabled=$true;IsTamperProtected=$false
        }
        LastRecord=100+$i*8
        PreferenceHashes=[pscustomobject]@{
            PromptEvidenceCollection=if ($i) {'C642C4B92649A1E433D9EB65C67A81BAB8B20AF0728BDA7D5F50A9E78D51A2D7'} else {'4C60A28A713FAF9C586BDCDD033E8E698332A488B61CDBA19D4C47EFB045C086'}
            EnableFileHashComputation='4C60A28A713FAF9C586BDCDD033E8E698332A488B61CDBA19D4C47EFB045C086'
        }
    }
    $raw|ConvertTo-Json -Compress -Depth 10 |Out-File -LiteralPath @($before,$after)[$i] -Encoding utf8
}
$key='HKLM\SOFTWARE\Microsoft\Windows Defender'
$asr='HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules\01443614-cd74-433a-b99e-2ecdc07bfc25'
$records=@(
    New-EventFixture Defender 100 5001 -100 @{}
    New-EventFixture Defender 101 2000 5 @{'Product Version'='4.18.11.0';'Current Security intelligence Version'='1.444.41.2';'Previous Security intelligence Version'='1.444.40.2'}
    New-EventFixture Defender 102 2014 11 @{'Product Version'='4.18.12.0'}
    New-EventFixture Defender 103 5007 21 @{'Old Value'="$key\Configuration\PromptEvidenceCollection = 0x0";'New Value'="$key\Configuration\PromptEvidenceCollection = 0x1"}
    New-EventFixture Defender 104 5007 31 @{'Old Value'="$key\MpEngine\EnableFileHashComputation = 1";'New Value'="$key\MpEngine\EnableFileHashComputation = 0"}
    New-EventFixture Defender 105 5007 39 @{'Old Value'="$asr = 0x2";'New Value'="$asr = 0x1"}
    New-EventFixture Defender 106 5007 128 @{'Old Value'="$key\Exclusions\Paths\D:\private-file\EnableFileHashComputation = 0";'New Value'='unknown user private-file'}
    New-EventFixture Defender 107 1116 240 @{'Threat Name'='private-threat'}
    New-EventFixture Defender 108 5013 360 @{'Product Version'='4.18.12.0';'Value'='private-field'}
)
$updates=@(
    New-EventFixture System 201 43 2 @{updateTitle='private-title KB2267602 (1.444.41.2)'}
    New-EventFixture System 210 19 5 @{updateTitle='Security Intelligence (KB2267602) - Version 1.444.41.2'}
    New-EventFixture System 211 19 9 @{updateTitle='Other product KB1234567 private-title'}
    New-EventFixture System 213 19 10 @{updateTitle='KB4052623 (4.18.26012.0)'}
    New-EventFixture System 214 19 320 @{updateTitle='KB4052623 KB2267602'}
    New-EventFixture System 220 20 430 @{updateTitle='KB5007651'}
)
function Invoke-EventFixture([object[]]$Defender=$records,[object[]]$System=$updates,[string]$Case='Normal',[string[]]$Inputs=@($before,$after),[string]$Device='Test-Device') {
    & $module {
        param($Output,$Paths,$Data,$UpdateRows,$Case,$Device)
        $reads=[Collections.Generic.List[string]]::new()
        function Get-DefenderPreferenceMachine { 'Test-Device' }
        function New-DefenderPreferenceReader([string]$Log,[string]$XPath) {
            $reads.Add($XPath)
            if ($Case -eq 'Unavailable') { throw 'private-provider-error' }
            $isSystem=$Log -eq 'System'
            if (-not $isSystem -and $Log -ne 'Microsoft-Windows-Windows Defender/Operational') {throw 'Wrong channel'}
            $reader=[pscustomobject]@{Queue=[Collections.Queue]::new();LogStatus=@()}
            if ($Case -eq 'Status') { $reader.LogStatus=@([pscustomobject]@{StatusCode=1}) }
            foreach ($evt in $(if ($isSystem) {$UpdateRows} else {$Data})) { $reader.Queue.Enqueue($evt) }
            $reader|Add-Member ScriptMethod ReadEvent { if ($this.Queue.Count) {return $this.Queue.Dequeue()} }
            $reader|Add-Member ScriptMethod Dispose {}
            $reader
        }
        $opt=@{Path=$Paths;OutputPath=$Output;IncludeLocalEvents=$Case -ne 'Offline'}
        if ($Case -ne 'Typed') { $opt.Format='WindowsPowerShellGuard';$opt.SourceHost=$Device }
        try {
            $report=Compare-MsDefenderPreference @opt
            [pscustomobject]@{Paths=$report;Reads=$reads;Model=Read-DefenderReport $report.JsonReport}
        } catch { if ($Case -eq 'Remote' -and $reads.Count -eq 0 -and $_.Exception.Message -like '*local computer*') {return 'Refused'};throw }
    } $dir $Inputs $Defender $System $Case $Device
}
$offline=Invoke-EventFixture -Case Offline
Confirm-Timeline ($offline.Reads.Count -eq 0 -and -not $offline.Model.PreferenceHistory.PSObject.Properties['LocalEvents']) 'saved comparison stays offline'
Confirm-Timeline ((Invoke-EventFixture -Case Remote -Device Other) -eq 'Refused') 'no local log query for a different host'
$result=Invoke-EventFixture
Confirm-Timeline ($result.Reads.Count -eq 2 -and $result.Reads[0] -match 'EventRecordID >= 100' -and $result.Reads[0] -match 'EventRecordID <= 108') 'inclusive bookmarks'
Confirm-Timeline ($result.Reads[1] -match '2026-03-29T00:55:00.000Z' -and $result.Reads[1] -match '2026-03-29T01:05:00.000Z') 'explicit UTC boundary across DST'
$path=$result.Paths.JsonReport
$summary=@(Get-MsDefenderPreferenceEvent -ReportPath $path -Coverage)
$events=@(Get-MsDefenderPreferenceEvent -ReportPath $path)
Confirm-Timeline ($summary.Count -eq 2 -and $summary[0].State -ceq 'IDs only' -and $summary[0].Examined -eq 9 -and $summary[0].Included -eq 7) 'legacy bookmark scope'
Confirm-Timeline ($summary[1].State -ceq 'Read' -and $summary[1].Examined -eq 6 -and $summary[1].Included -eq 4) 'distinct update scope'
Confirm-Timeline ($events.Count -eq 11 -and $events[0].Id -eq 43 -and $events[-1].Id -eq 20) 'chronological merged view'
$configuration=@(Get-MsDefenderPreferenceEvent -ReportPath $path -Id 5007)
Confirm-Timeline ($configuration.Count -eq 4 -and $configuration[0].Relation -ceq 'Matches observations' -and $configuration[1].Relation -ceq 'Differs from observations') 'match by field and both values'
Confirm-Timeline ($configuration[2].BeforeArea -ceq 'ASR rule' -and $configuration[2].BeforeSource -ceq 'Policy' -and
    $configuration[2].BeforeCode -eq 2 -and $configuration[2].AfterCode -eq 1) 'rule assignment and registry branch'
Confirm-Timeline ($configuration[3].BeforeArea -ceq 'Exclusions' -and $null -eq $configuration[3].BeforeCode -and $null -eq $configuration[3].BeforeName) 'exclude arbitrary file names and paths'
Confirm-Timeline (@($events|Where-Object { $_.Id -eq 2000 -and $_.Version -eq '1.444.41.2' -and $_.PriorVersion -eq '1.444.40.2' }).Count -eq 1) 'intelligence transition'
Confirm-Timeline (@($events|Where-Object { $_.Id -eq 2014 -and $_.Platform -eq '4.18.12.0' }).Count -eq 1) 'platform record'
Confirm-Timeline (@($events|Where-Object { $_.Id -eq 19 -and $_.Update -eq 'KB4052623' -and $_.Version -eq '4.18.26012.0' }).Count -eq 1) 'known update and version'
Confirm-Timeline (@(Get-MsDefenderPreferenceEvent -ReportPath $path -Id 0 -WarningAction SilentlyContinue).Count -eq 0) 'zero ID never selects all events'
Confirm-Timeline ([IO.File]::ReadAllText($path) -notmatch 'private-|HKLM|KB1234567|Threat Name') 'no raw registry text, threats or titles'
Copy-Item -LiteralPath $path -Destination (Join-Path $OutputRoot 'preference-events.json') -Force
Copy-Item -LiteralPath $result.Paths.HtmlReport -Destination (Join-Path $OutputRoot 'preference-events.html') -Force
$incidental=@(
    New-EventFixture System 221 19 13 @{updateTitle='KB2267602 from http://10.23.45.67/packages'}
    New-EventFixture System 222 19 14 @{updateTitle='KB4052623 on node-10.23.45.67'}
    New-EventFixture System 223 19 15 @{updateTitle='KB2267602 (10.23.45.67)'}
    New-EventFixture System 224 19 16 @{updateTitle='KB2267602 - Version 1.444.41.2 from 10.23.45.67'}
    New-EventFixture System 225 19 17 @{updateTitle='KB4052623, version 4.18.10000.25'}
    New-EventFixture System 226 19 18 @{updateTitle='KB2267602 (1.444.41.2)'}
    New-EventFixture System 227 19 19 @{updateTitle='KB5007651 (Version 10.0.29000.3)'}
)
$filtered=Invoke-EventFixture -System $incidental
$limited=$filtered.Model.PreferenceHistory.LocalEvents[1].Events
Confirm-Timeline ($limited.Count -eq 7 -and @($limited[0..3]|Where-Object {$null -ne $_.Version}).Count -eq 0) 'never report a network address or ambiguous tuple as the version'
Confirm-Timeline ($limited[4].Version -ceq '4.18.10000.25' -and $limited[5].Version -ceq '1.444.41.2' -and $limited[6].Version -ceq '10.0.29000.3') 'recognized release context for each family'
foreach ($file in $filtered.Paths.JsonReport,$filtered.Paths.HtmlReport) {
    Confirm-Timeline (-not [IO.File]::ReadAllText($file).Contains('10.23.45.67')) 'no incidental title address'
}
$typed=@(foreach($i in 0..1) {
    $rep=[IO.File]::ReadAllText($path) | ConvertFrom-Json
    $h=$rep.PreferenceHistory
    $h.PSObject.Properties.Remove('LocalEvents')
    $s=$h.Samples[$i]
    $s.HashPolicy='Absent';$s.HashProduct='Disabled'
    $s.SourceSha256=$null
    $s.MarkerTicks=[string]$records[8*$i].TimeCreated.ToUniversalTime().Ticks
    foreach ($f in $s.Fields) { $f.Type='Boolean' }
    $h.Samples=@($s);$h.Format='Snapshot';$h.Identity='Recorded'
    $output=Join-Path $dir "sample-$i.json"
    $rep|ConvertTo-Json -Compress -Depth 20|Out-File -LiteralPath $output -Encoding utf8
    $output
})
$matched=Invoke-EventFixture -Case Typed -Inputs $typed
Confirm-Timeline ($matched.Model.PreferenceHistory.LocalEvents[0].State -ceq 'Bookmarks matched') 'typed times match both log anchors'
Confirm-Timeline (@(Get-MsDefenderPreferenceEvent -ReportPath $matched.Paths.JsonReport -Id 19,43).Count -eq 3) 'explicit update IDs'
foreach ($i in 0,8) {
    $original=$records[$i].TimeCreated
    try {
        $records[$i].TimeCreated=$original.AddTicks(1)
        $stale=Invoke-EventFixture -Case Typed -Inputs $typed
        $gap=$stale.Model.PreferenceHistory.LocalEvents[0]
        Confirm-Timeline ($gap.State -ceq 'Discontinuous' -and -not $gap.Events.Count -and $null -eq $gap.Examined) "one tick mismatch at anchor $i"
        Confirm-Timeline ($stale.Model.PreferenceHistory.LocalEvents[1].Events.Count -eq 4) 'independent update context'
    } finally { $records[$i].TimeCreated=$original }
}
$partial=Invoke-EventFixture -Defender ($records[0..2]+$records[4..8])
$gap=$partial.Model.PreferenceHistory.LocalEvents[0]
Confirm-Timeline ($gap.State -ceq 'Discontinuous' -and -not $gap.Events.Count -and $null -eq $gap.Examined) 'missing interior ID'
$warning=@()
$remaining=@(Get-MsDefenderPreferenceEvent -ReportPath $partial.Paths.JsonReport -WarningAction SilentlyContinue -WarningVariable +warning)
Confirm-Timeline ($remaining.Count -eq 4 -and $warning.Count -eq 2 -and ($warning -join ' ') -match 'Legacy guards' -and ($warning -join ' ') -match 'Incomplete') 'incomplete timeline and unverified identity warnings'
Copy-Item -LiteralPath $partial.Paths.JsonReport -Destination (Join-Path $OutputRoot 'preference-events-gap.json') -Force
$none=Invoke-EventFixture -Defender @() -System @()
$emptyWindows=$none.Model.PreferenceHistory.LocalEvents
Confirm-Timeline ($emptyWindows[0].State -ceq 'Discontinuous' -and $emptyWindows[1].State -ceq 'Read' -and $emptyWindows[1].Examined -eq 0) 'empty log vs no matching updates'
foreach ($case in 'Unavailable','Status') {
    $failed=Invoke-EventFixture -Case $case
    foreach ($window in $failed.Model.PreferenceHistory.LocalEvents) {
        Confirm-Timeline ($window.State -ceq 'Unavailable' -and -not $window.Events.Count -and $null -eq $window.Examined) 'read failure or channel status'
    }
    Confirm-Timeline ([IO.File]::ReadAllText($failed.Paths.JsonReport) -notmatch 'private-provider') 'omit raw error'
}
$end=New-EventFixture System 221 19 600 @{updateTitle='KB4052623'}
$outside=Invoke-EventFixture -System ($updates+@($end))
Confirm-Timeline ($outside.Model.PreferenceHistory.LocalEvents[1].State -ceq 'Discontinuous') 'the later start is an exclusive bound'
$cap=@(foreach ($i in 1..513) { New-EventFixture System $i 19 30 @{updateTitle='KB4052623'} })
$over=Invoke-EventFixture -System $cap
$updatesAtCap=$over.Model.PreferenceHistory.LocalEvents[1]
Confirm-Timeline ($updatesAtCap.State -ceq 'Limit reached' -and -not $updatesAtCap.Events.Count) 'discard partial oversized set'
$limit=Invoke-EventFixture -System $cap[0..511]
Confirm-Timeline ($limit.Model.PreferenceHistory.LocalEvents[1].Events.Count -eq 512) 'complete set at cap'
foreach ($fault in 'old','span','missing','reverse') {
    $right=[IO.File]::ReadAllText($typed[1])|ConvertFrom-Json
    $s=$right.PreferenceHistory.Samples[0]
    switch ($fault) {
        old { $s.StartedMs+=2678400001L;$s.FinishedMs=$s.StartedMs }
        span { $s.MarkerId='32868' }
        missing { $s.MarkerTicks=$null;$s.MarkerId=$null }
        reverse { $s.MarkerId='99' }
    }
    $changed=Join-Path $dir 'different.json'
    $right | ConvertTo-Json -Compress -Depth 20 | Out-File -LiteralPath $changed -Encoding utf8
    $skip=Invoke-EventFixture -Case Typed -Inputs @($typed[0],$changed)
    $state=@{old='Interval too long';span='Limit reached';missing='Missing bookmark';reverse='Discontinuous'}
    Confirm-Timeline ($skip.Model.PreferenceHistory.LocalEvents[0].State -ceq $state[$fault] -and $skip.Reads.Count -eq [int]($fault -ne 'old')) "no query for $fault"
}
foreach ($fault in 'first','count','typed','empty','id','clock','state','text','extra','area','vendor','source','width','version','oversized','order','location','marker','label','array','negative','side','one','network','family') {
    $r=[IO.File]::ReadAllText($path)|ConvertFrom-Json
    $h=$r.PreferenceHistory
    $w=$h.LocalEvents[0];$u=$h.LocalEvents[1]
    $x=$w.Events[2]
    switch ($fault) {
        first { $w.From=2 }
        count { $w.Examined=1 }
        typed { $w.State='Bookmarks matched' }
        empty { $w.Events=@() ;$w.Channel='System' }
        id { $x.RecordId=$w.Events[0].RecordId }
        clock { $u.Events[0].Ticks=[string]$base.AddDays(-1).Ticks }
        state { $w.State='Unavailable' }
        text { $u.Events[0].Update='KB7654321' }
        network { $u.Events[0].Version='10.23.45.67' }
        family { $u.Events[0].Version='4.18.26012.0' }
        extra { $x|Add-Member NoteProperty Message 'private' }
        area { $x.BeforeArea='Exclusions' }
        vendor { $u.Events[0].Id=5007 }
        source { $x.AfterSource='GPO' }
        width { $x.BeforeCode=2 }
        version { $w.Events[0].Version='fake' }
        oversized { $u.Examined=65537 }
        order { $h.LocalEvents=@($u,$w) }
        location { $w.Events[4].BeforeName='0'*36 }
        marker { $x.RecordId='109' }
        label { $x.AfterName='promptevidencecollection' }
        array { $u.Events=$u.Events[0] }
        negative { $u.Events[0].Ticks='-1' }
        side { $w.Events[0].AfterArea='Other' }
        one { $h.Samples=@($h.Samples[0]);$h.LocalEvents=@() }
    }
    $bad=$false
    try { & $module { param($text) ConvertFrom-DefenderReportJson $text 'saved' } (ConvertTo-Json -InputObject $r -Depth 20 -Compress) |Out-Null }
    catch { $bad=$_.Exception.Message -like '*Invalid preference history*' }
    Confirm-Timeline $bad "reject malformed $fault"
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$book=Export-MsDefenderWorkbook -ReportPath $path -OutputPath (Join-Path $dir 'changes.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
function Read-WindowPart([string]$Part) {
    $reader=[IO.StreamReader]::new($archive.GetEntry($Part).Open())
    try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
}
try {
    $tabs=@((Read-WindowPart 'xl/workbook.xml').workbook.sheets.sheet.name)
    $sheets=@{PreferenceWindows=2;PreferenceEvents=11}
    foreach ($name in $sheets.Keys) {
        $idx=[array]::IndexOf($tabs,$name)+1
        Confirm-Timeline ($idx -gt 0) "include $name"
        $part=Read-WindowPart "xl/worksheets/sheet$idx.xml"
        Confirm-Timeline ($part.worksheet.sheetData.row.Count -eq $sheets[$name]+1) "record count in $name"
        Confirm-Timeline ($null -eq $part.SelectSingleNode('//*[local-name()="f"]')) 'no executable cell'
    }
} finally { $archive.Dispose() }
Write-Host "[PASS] $($checks.Count) preference event checks."
