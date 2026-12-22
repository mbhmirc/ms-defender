#Requires -Version 5.1
# Offline tests for the Windows validation report. No antivirus cmdlets or system logs.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('windows-'+[guid]::NewGuid().ToString('N')))).FullName
$checks=[Collections.Generic.List[string]]::new()
function Check-Window([bool]$Pass,[string]$Test) {
    if (-not $Pass) {throw "Windows validation check failed for $Test"}
    $checks.Add($Test)
}
function Expect-Rejected([scriptblock]$Block,[string]$Test) {
    $caught=$false
    try { & $Block | Out-Null } catch { $caught=$true }
    Check-Window $caught $Test
}
. (Join-Path $PSScriptRoot 'validation/WindowsEvidence.ps1')
# A stale last record can survive when a channel has been disabled.
function Get-WinEvent {
    [CmdletBinding()]
    param([string]$LogName,[string]$ListLog,[int]$MaxEvents)
    if ($ListLog) {return [pscustomobject]@{IsEnabled=$script:channelEnabled}}
    $value=[pscustomobject]@{RecordId=2008;TimeCreated=[datetime]::UtcNow}
    $value | Add-Member ScriptMethod Dispose {}
    $value
}
$script:channelEnabled=$true
Check-Window ((Get-ValidationLogMarker).Id -eq 2008) 'enabled channel marker'
$script:channelEnabled=$false
Expect-Rejected { Get-ValidationLogMarker } 'disabled channel with a retained event'
if ($env:OS -eq 'Windows_NT') {
    $local=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('review-'+[guid]::NewGuid().ToString('N'))))
    $archive=[IO.Directory]::CreateDirectory((Join-Path $local.FullName 'archive'))
    $link=Join-Path $local.FullName 'redirected'
    $alias=Join-Path $local.FullName 'cloud'
    $future=Join-Path $local.FullName 'private\subdirectory'
    $testRepo=Split-Path -Parent $PSScriptRoot
    Check-Window ((Resolve-ValidationOutput $future $testRepo) -eq $future -and -not (Test-Path -LiteralPath $future)) 'a future local path is checked before any writes'
    $eventPath=Join-Path $local.FullName 'filtered.evtx'
    Check-Window ((Resolve-ValidationEventFile $eventPath $testRepo) -eq $eventPath -and -not (Test-Path -LiteralPath $eventPath)) 'a local EVTX destination is checked before any writes'
    Expect-Rejected { Resolve-ValidationEventFile (Join-Path $local.FullName 'old.txt') $testRepo } 'unexpected event file extension'
    Expect-Rejected { Resolve-ValidationEventFile (Join-Path $testRepo 'filtered.evtx') $testRepo } 'event export inside checkout'
    Expect-Rejected { Resolve-ValidationOutput (Join-Path $testRepo 'capture') $testRepo } 'inside checkout'
    Expect-Rejected { Resolve-ValidationOutput (Join-Path $alias 'child') $testRepo @($alias) } 'configured sync root'
    Check-Window ((Resolve-ValidationOutput ($alias+'-sibling') $testRepo @($alias)) -eq ($alias+'-sibling')) 'similar sibling shares only a prefix'
    Expect-Rejected { Resolve-ValidationOutput '\\unavailable.invalid\private-log' $testRepo } 'network path rejected lexically'
    if ($local.Name -notmatch '^review-[a-f0-9]{32}$' -or $link -ne (Join-Path $local.FullName 'redirected')) {throw 'Unexpected fixture path.'}
    try {
        $junction=New-Item -ItemType Junction -Path $link -Target $archive.FullName -ErrorAction Stop
        Expect-Rejected { Resolve-ValidationOutput (Join-Path $link 'new\child') $testRepo } 'junction ancestor refused'
        Expect-Rejected { Resolve-ValidationEventFile (Join-Path $link 'test.evtx') $testRepo } 'no event export through a directory link'
        $nested=[IO.Directory]::CreateDirectory((Join-Path $archive.FullName 'child'))
        $archived=Join-Path $nested.FullName 'pair.evtx'
        $linked=Join-Path $link 'child'
        try {
            [IO.File]::WriteAllText($archived,'synthetic')
            Expect-Rejected { Get-ValidationFileList $linked } 'reject a run behind a directory link'
            Expect-Rejected { Resolve-ValidationEventInput (Join-Path $linked 'pair.evtx') } 'no saved pair behind a directory link'
            Check-Window ((Resolve-ValidationEventInput $archived) -ceq $archived) 'local nonempty input accepted'
            Expect-Rejected { Resolve-ValidationEventInput '\\unavailable.invalid\private-log\test.evtx' } 'saved pair must stay local'
            $oldSync=$env:OneDrive
            try {
                $env:OneDrive=$archive.FullName
                Expect-Rejected { Resolve-ValidationEventInput $archived } 'refuse synced event input'
                Expect-Rejected { Get-ValidationFileList $nested.FullName } 'refuse synced receipt tree'
            } finally { $env:OneDrive=$oldSync }
            [IO.File]::WriteAllText($archived,'')
            Expect-Rejected { Resolve-ValidationEventInput $archived } 'empty event input'
        } finally {
            [IO.File]::Delete($archived)
            [IO.Directory]::Delete($nested.FullName,$false)
        }
        Check-Window (-not (Test-Path -LiteralPath (Join-Path $archive.FullName 'new'))) 'no writes through the link'
    } finally {
        if ([IO.Directory]::Exists($link) -and ([IO.File]::GetAttributes($link) -band [IO.FileAttributes]::ReparsePoint)) {
            [IO.Directory]::Delete($link,$false)
        }
        [IO.Directory]::Delete($archive.FullName,$false)
        [IO.Directory]::Delete($local.FullName,$false)
    }
}
function New-SampleState {
    [pscustomobject]@{
        PreferenceHashes=@{Example='a'*64;Other='b'*64}
        Status=[ordered]@{AntivirusEnabled=$true;RealTimeProtectionEnabled=$true;AMRunningMode='Normal'}
        LastRecord=700L
    }
}
$before=New-SampleState
$after=New-SampleState
$after.LastRecord=714L
$quiet=Compare-ValidationStates $before $after @() $true
Check-Window ($quiet.Verified -and $quiet.Checked -eq 2 -and $quiet.Differences -eq 0 -and $quiet.ActiveBoth) 'agreeing preferences and runtime state'
Check-Window (($quiet|ConvertTo-Json -Compress) -notmatch 'Example|Other|aaaaaa') 'omit names, values and preference fingerprints'
Check-Window (-not (Compare-ValidationStates $before $after @() $false).Verified) 'missing log window'
$activity=Compare-ValidationStates $before $after @(5007,5007,5013) $true
Check-Window (-not $activity.Verified -and $activity.Changes -eq 3 -and $activity.EventCounts.Count -eq 2) 'configuration events block an unqualified pass'
$after.PreferenceHashes.Example='c'*64
$after.PreferenceHashes.Remove('Other')
$after.PreferenceHashes.Add('New','d'*64)
$delta=Compare-ValidationStates $before $after @() $true
Check-Window ($delta.Differences -eq 3 -and -not $delta.Verified) 'changed, added and removed entries'
$after=New-SampleState
$after.Status.RealTimeProtectionEnabled=$false
Check-Window (-not (Compare-ValidationStates $before $after @() $true).ActiveBoth) 'changed active state'
$after=New-SampleState
$after.LastRecord=1
Check-Window (-not (Compare-ValidationStates $before $after @() $true).Verified) 'new log sequence'
$after=New-SampleState
$after.PreferenceHashes.Clear()
Check-Window (-not (Compare-ValidationStates $after $after @() $true).Verified) 'an empty read is not proof'
function New-SampleResponse {
    $id='d14313bd-7003-433c-a28e-ee3b431a1a1b'
    $test='Virus:DOS/EICAR_Test_File'
    $records=@(
        [pscustomobject]@{Id=1116;Record=200;DetectionId=$id;Threat=$test;Timestamp='2026-03-05T05:30:25.1230001Z';Outcome='Detected'}
        [pscustomobject]@{Id=1117;Record=205;DetectionId=$id;Threat=$test;Timestamp='2026-03-05T05:30:27.1230002Z';Outcome='Protective action recorded';ActionId='2';ErrorCode='0x00000000'}
    )
    foreach ($record in $records) {
        $record|Add-Member NoteProperty Stream 'test'
        $record|Add-Member NoteProperty Log 'pair.evtx'
        $record|Add-Member NoteProperty Area 'Detection'
    }
    $records[1]|Add-Member NoteProperty Action 'Quarantine'
    $sequence=[pscustomobject]@{
        Kind='Detection';StartId=1116;EndId=1117;StartRecord=200;EndRecord=205;Link=$id;ElapsedMs=2000.0001;Outcome='Protective action recorded'
        Stream='test';Log='pair.evtx';StartUtc=$records[0].Timestamp;FirstUtc=$records[0].Timestamp;EndUtc=$records[1].Timestamp
        Threat=$test;Responses=1;PriorErrors=0;Action=$records[1].Action;ErrorCode=$records[1].ErrorCode
    }
    $headers=@($records | ForEach-Object {
        [pscustomobject]@{Provider='Microsoft-Windows-Windows Defender';Id=$_.Id;Record=$_.Record;Log=$_.Log
            Channel='Microsoft-Windows-Windows Defender/Operational';Timestamp=([datetimeoffset]$_.Timestamp).UtcDateTime.ToString('u')}
    })
    [pscustomobject]@{
        ReportMetadata=[pscustomobject]@{BundleType='EVTX';SourceSha256='a'*64}
        SupportBundle=[pscustomobject]@{
            Detections=$records;Events=$headers
            Activity=[pscustomobject]@{Limited=$false;Rejected=0;Incidents=@($sequence)}
        }
    }
}
$decimalCase=New-SampleResponse
$decimalCase.SupportBundle.Activity.Incidents[0].ElapsedMs=[decimal]::Parse('2000.000100000001',[cultureinfo]::InvariantCulture)
Check-Window ((Get-ValidationResponse $decimalCase ('a'*64)).Matched) 'Windows PowerShell JSON decimals retain tick precision'
$decimalCase.SupportBundle.Activity.Incidents[0].ElapsedMs='2000.0001'
Expect-Rejected { Get-ValidationResponse $decimalCase ('a'*64) } 'a string cannot supply an elapsed measurement'
$positive=Get-ValidationResponse (New-SampleResponse) ('a'*64)
Check-Window ($positive.Matched -and $positive.ElapsedMs -eq 2000.0001 -and $positive.ActionId -eq '2') 'exact saved pair'
Check-Window (($positive|ConvertTo-Json -Compress) -notmatch 'd14313bd|Virus:DOS') 'no raw record identifiers or names in summary'
foreach ($alter in @(
    {$s.Detections[1].Threat='Virus:DOS/EICAR_Other'},
    {$s.Activity.Incidents[0].Threat='Virus:DOS/EICAR_Other'},
    {$s.Activity.Incidents[0].StartUtc='2026-03-05T05:30:25.1230002Z'},
    {$s.Activity.Incidents[0].EndUtc='2026-03-05T05:30:27.1230003Z'},
    {$s.Activity.Incidents[0].Responses=2},
    {$s.Activity.Incidents[0].PriorErrors=1},
    {$s.Activity.Incidents[0].Action='Allow'},
    {$s.Activity.Incidents[0].ErrorCode='0x00000001'},
    {$s.Activity.Incidents[0].ElapsedMs=[double]::NaN},
    {$s.Events[1].Timestamp='2026-03-05 05:30:28Z'},
    {$s.Detections[0].Stream='different'},
    {$s.Detections[1].Log='different.evtx'},
    {$s.Events[0].Log='different.evtx'},
    {$s.Detections[0].Threat='other-Eicarish'},
    {$s.Detections[1].DetectionId='11dab23f-894b-41a3-a427-8413e42ad443'},
    {$s.Detections[1].ActionId='9'},
    {$s.Detections[1].ErrorCode='0x80000001'},
    {$s.Detections[1].Timestamp='2026-03-05T05:30:24Z'},
    {$s.Events[0].Channel='Microsoft-Windows-Windows Defender/WHC'},
    {$s.Events[1].Channel=$null},
    {$s.Events[1].Provider='Unrelated'},
    {$s.Events[1].Record=99},
    {$s.Events+=@($s.Events[0])},
    {$s.Activity.Incidents[0].Link=$null},
    {$s.Activity.Incidents[0].ElapsedMs=99},
    {$s.Activity.Limited=$true},
    {$s.Activity.Rejected=1},
    {$sample.ReportMetadata.SourceSha256='f'*64}
)) {
    $sample=New-SampleResponse
    $s=$sample.SupportBundle
    . $alter
    Expect-Rejected {Get-ValidationResponse $sample ('a'*64)} 'reject mismatched saved response'
}
function New-SampleCapture {
    # Two distinct files, three measured visits. Rank numbers can move
    # between replays when an equal-duration tie is resolved differently.
    $epoch=1772725200000L
    $rows=@(foreach ($i in 1..10) {
        $leaf=if ($i -eq 1) {'alpha.dat'} else {'beta.dat'}
        [pscustomobject]@{
            Target="C:\Example\$leaf";Process='C:\Tools\Builder.exe';Type='Real-time';Skip='Not skipped'
            State=if ($i -le 7) {'Measured'} else {'Skipped'}
            OffsetMs=(10*$i-0.2345);DurationMs=if ($i -le 3) {17.0187} else {1}
        }
    })
    $ranked=@(foreach ($i in 1..5) {
        $r=$rows[$i-1]
        [pscustomobject]@{
            TargetPath=$r.Target;ProcessPath=$r.Process;ScanType=$r.Type;SkipReason=$r.Skip
            StartUnixMs=$epoch+10*$i;DurationMs=[math]::Round($r.DurationMs,2)
        }
    })
    $matches=@(foreach ($i in 1..2) {
        [pscustomobject]@{Rank=$i;File=($ranked[$i-1].TargetPath -split '\\')[-1];DurationMs=17.02;OffsetMs=10*$i}
    })
    $replayed=@(foreach ($i in 1..3) {
        $r=$rows[$i-1]
        [pscustomobject]@{Rank=$i;File=($r.Target -split '\\')[-1];DurationMs=$r.DurationMs;OffsetMs=$r.OffsetMs;Helper=($i -eq 1)}
    })
    [pscustomobject]@{
        TopScanContexts=$ranked
        ReportMetadata=[pscustomobject]@{SyntheticWorkload=$true;ExclusionValidation=$false;RecordingSha256='f'*64;RecordDuration=30;RealTimeProtection=$true;RecordingStartUnixMs=$epoch;MinDurationMs=0}
        TraceLink=[pscustomobject]@{Method='Recording SHA-256';RecordingSha256='f'*64;SamplesInTrace=15;ReplayMinDurationMs=0}
        ExclusionSuggestions=@()
        LoadEvidence=[pscustomobject]@{
            InventorySha256='e'*64;Mode='Mixed';Files=9;Bytes=32768;NativeHelper=$true;Children=2;OverlapMs=28315;CleanupVerified=$true
            CustomScan=$false;Examined=5;MatchedCount=2;Matches=$matches
        }
        LoadReplay=[pscustomobject]@{
            InventorySha256='e'*64;MatchedCount=3;Examined=10;DistinctFiles=2;HelperScans=1;Matches=$replayed
        }
        ScanProfile=[pscustomobject]@{
            Rows=$rows;StartUnixMs=$epoch;StartRemainderTicks=2345
            SourceRows=10;ReportedTotal=10;Measured=7;Skipped=3;Unknown=0;ReportedSkipped=3
            Coverage='All reported rows';BusyMs=120.75;P95Ms=19.75;PeakParallel=2;TotalMs=150.59
        }
    }
}
$sample=New-SampleCapture
$cap=Get-ValidationCapture $sample 'Mixed' $false
Check-Window ($cap.Generated -eq 9 -and $cap.Ranked -eq 2 -and $cap.Replayed -eq 3 -and $cap.Distinct -eq 2) 'separate generator, ranked, replay and distinct counts'
Check-Window ($cap.Measurements -eq 7 -and $cap.Skipped -eq 3 -and $cap.BusyMs -eq 120.75) 'trace accounting'
foreach ($alter in @(
    {$sample.ReportMetadata.ExclusionValidation=$true},
    {$sample.ExclusionSuggestions=@(1)},
    {$sample.LoadEvidence.CleanupVerified=$false},
    {$sample.LoadEvidence.NativeHelper=$false},
    {$sample.LoadEvidence.Bytes=0},
    {$sample.LoadEvidence.Bytes='1'},
    {$sample.LoadEvidence.MatchedCount=0},
    {$sample.LoadEvidence.Mode='NativeExe'},
    {$sample.LoadEvidence.CustomScan=$true},
    {$sample.LoadReplay.MatchedCount=0},
    {$sample.LoadReplay.DistinctFiles=5},
    {$sample.LoadReplay.InventorySha256='c'*64},
    {$sample.ScanProfile.Unknown=1},
    {$sample.ScanProfile.ReportedTotal=9;$sample.ScanProfile.Coverage='Count mismatch'},
    {$sample.ScanProfile.ReportedTotal=9;$sample.ScanProfile.Coverage='Partial'},
    {$sample.ScanProfile.ReportedTotal=11;$sample.ScanProfile.ReportedSkipped=2;$sample.ScanProfile.Coverage='Partial'},
    {$sample.ScanProfile.Coverage='not reported'},
    {$sample.ScanProfile.Unknown=-1;$sample.ScanProfile.Measured=8},
    {$sample.LoadReplay.Matches=$sample.LoadReplay.Matches[0..0];$sample.LoadReplay.MatchedCount=1;$sample.LoadReplay.DistinctFiles=1},
    {$sample.LoadReplay.Matches[1].Rank=1},
    {$sample.LoadEvidence.Matches[0].Rank=2},
    {$sample.ScanProfile.Rows[1].Target='C:\Other\beta.dat'},
    {$sample.ScanProfile.Rows[1].Process='C:\Other\Builder.exe'},
    {$sample.ScanProfile.Rows[1].State='Skipped'},
    {$sample.TopScanContexts[0].SkipReason='Excluded'},
    {$sample.TopScanContexts[0] | Add-Member NoteProperty ScanState 'Skipped'},
    {$sample.ScanProfile.Rows[0].Skip='Optimization'},
    {$sample.TopScanContexts[0].StartUnixMs++},
    {$sample.TopScanContexts[0].DurationMs+=0.01;$sample.LoadEvidence.Matches[0].DurationMs+=0.01},
    {$sample.LoadReplay.Matches[1].OffsetMs+=1},
    {$sample.LoadReplay.Matches[1].DurationMs+=0.1},
    {$sample.LoadReplay.HelperScans=0},
    {$sample.TraceLink.ReplayMinDurationMs=1},
    {$sample.TraceLink.Method='Ranked scan match'},
    {$sample.TraceLink.RecordingSha256='b'*64}
)) {
    $sample=New-SampleCapture
    . $alter
    Expect-Rejected {Get-ValidationCapture $sample 'Mixed' $false} 'reject unverified activity'
}
$sample=New-SampleCapture
$sample.ScanProfile.Rows[0],$sample.ScanProfile.Rows[1]=$sample.ScanProfile.Rows[1],$sample.ScanProfile.Rows[0]
$sample.LoadReplay.Matches[0].Rank=2
$sample.LoadReplay.Matches[1].Rank=1
$changed=Get-ValidationCapture $sample 'Mixed' $false
Check-Window ($changed.Ranked -eq 2) 'matching by identity tolerates a change in rank'
$sample.ScanProfile.Coverage='Partial'
$sample.ScanProfile.ReportedTotal=12
$sample.ScanProfile.ReportedSkipped=5
$partial=Get-ValidationCapture $sample 'Mixed' $false
Check-Window ($partial.Coverage -eq 'Partial') 'known partial sample with consistent totals'
foreach ($fallback in 'ProcessImage','ProcessName') {
    $sample=New-SampleCapture
    $row=$sample.TopScanContexts[0]
    $row.ProcessPath=$null
    $row|Add-Member NoteProperty $fallback 'Builder.exe'
    $row.ScanType='n/a'
    $sample.ScanProfile.Rows[0].Process='Builder.exe'
    $sample.ScanProfile.Rows[0].Type=''
    $aligned=Get-ValidationCapture $sample 'Mixed' $false
    Check-Window ($aligned.Ranked -eq 2) "$fallback and an unreported type refer to the same observation"
    $row.ProcessPath='C:\Tools\Builder.exe'
    Expect-Rejected { Get-ValidationCapture $sample 'Mixed' $false } 'full process path cannot be replaced by an image'
    $row.ProcessPath=$null
    $sample.ScanProfile.Rows[0].Type='Real-time'
    Expect-Rejected { Get-ValidationCapture $sample 'Mixed' $false } 'a missing type cannot match an explicit type'
}
$sample=New-SampleCapture
$sample.ScanProfile.Rows[0].DurationMs=17.025
$sample.LoadReplay.Matches[0].DurationMs=17.025
$midpoint=Get-ValidationCapture $sample 'Mixed' $false
Check-Window ($midpoint.Ranked -eq 2) 'legacy midpoint remains valid across .NET runtimes'
$sample.ScanProfile.Rows[0].DurationMs=17.0251
$sample.LoadReplay.Matches[0].DurationMs=17.0251
Expect-Rejected { Get-ValidationCapture $sample 'Mixed' $false } 'legacy rounding tolerance stops at fifty ticks'
$sample=New-SampleCapture
$sample.ReportMetadata|Add-Member NoteProperty RankedDurationDecimals 4
Expect-Rejected { Get-ValidationCapture $sample 'Mixed' $false } 'tick-precise rows disallow older rounding'
foreach ($i in 0..1) {
    $sample.TopScanContexts[$i].DurationMs=17.0187
    $sample.LoadEvidence.Matches[$i].DurationMs=17.0187
}
$sample.ReportMetadata|Add-Member NoteProperty ReplayDuplicateStartWarnings 1
$strict=Get-ValidationCapture $sample 'Mixed' $false
Check-Window ($strict.Coverage -match 'duplicate start') 'reader warnings follow a capture into the summary'
$sample.LoadEvidence.CustomScan=$true
$custom=Get-ValidationCapture $sample 'Mixed' $true
Check-Window ($custom.CustomScan -and $null -eq $custom.ScanElapsedMs) 'custom workload alone gives no completion'
$area=[IO.Directory]::CreateDirectory((Join-Path $dir 'check-integrity')).FullName
$leaf=Join-Path $area 'report.json'
[IO.File]::WriteAllText($leaf,'abc')
$anchor=Write-ValidationManifest $area
$clean=Test-ValidationManifest $area $anchor
Check-Window ($clean.Files -eq 1 -and $clean.Matched -and $clean.AnchorChecked) 'receipt verifies against separate hash'
Check-Window (-not (Test-ValidationManifest $area '').AnchorChecked) 'local comparison without external anchor is explicit'
Expect-Rejected {Test-ValidationManifest $area ('e'*64)} 'wrong receipt digest'
[IO.File]::WriteAllText($leaf,'cba')
Expect-Rejected {Test-ValidationManifest $area $anchor} 'same-length edit'
[IO.File]::WriteAllText($leaf,'abc')
[IO.File]::WriteAllText((Join-Path $area 'extra.json'),'new')
Expect-Rejected {Test-ValidationManifest $area $anchor} 'added file'
Expect-Rejected {Write-ValidationManifest $area} 'no overwriting evidence'
$receipt=Join-Path $area 'integrity.json'
$copy=Get-Content -LiteralPath $receipt -Raw -Encoding UTF8|ConvertFrom-Json
$copy.Files[0].Bytes='3'
$copy|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $receipt -Encoding UTF8
Expect-Rejected {Test-ValidationManifest $area ''} 'invalid byte counter type'
$copy.Files[0].Bytes=3
$copy.Files[0].File='../outside.json'
$copy|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $receipt -Encoding UTF8
Expect-Rejected {Test-ValidationManifest $area ''} 'ignore external paths in untrusted receipts'
$example=[pscustomobject]@{
    SchemaVersion=1;Status='Passed';StartedUtc='2026-03-05T05:30:25Z';FinishedUtc='2026-03-05T05:32:17Z'
    Protection=$quiet;Captures=@($cap,$custom);OrdinaryEvents=2;Eicar=$positive;ResponseSource='Saved replay'
    Failures=@()
}
$custom.ScanElapsedMs=823.1234
$example.Captures[0].Coverage='Partial <script>testInput=123</script>'
Write-ValidationPage $example (Join-Path $dir 'validation.html')
$rendered=[IO.File]::ReadAllText((Join-Path $dir 'validation.html'))
Check-Window ($rendered -notmatch '<script|https?:|d14313bd|Virus:DOS|@@\w+@@' -and $rendered.Contains('&lt;script&gt;')) 'escape untrusted data and use local assets'
Check-Window ($rendered.Contains('run-02/scan.html') -and $rendered.Contains('run-01/trace.html') -and $rendered.Contains('eicar/report.html')) 'fixed local report destinations'
Copy-Item -LiteralPath (Join-Path $dir 'validation.html') -Destination (Join-Path $OutputRoot 'validation.html') -Force
$example.Status='Incomplete'
$example.Protection=$null
$example.Captures=@();$example.OrdinaryEvents=0;$example.Eicar=$null;$example.ResponseSource='Not requested'
$example.Failures=@('Evidence unavailable')
Write-ValidationPage $example (Join-Path $dir 'incomplete.html')
$rendered=[IO.File]::ReadAllText((Join-Path $dir 'incomplete.html'))
Check-Window ($rendered -notmatch 'run-01/trace|eicar/report|ordinary/report|@@\w+@@' -and $rendered.Contains('Incomplete')) 'no success claim or broken links after failure'
foreach ($f in 'Test-EventArchive.ps1','Test-Detection.ps1') {
    Check-Window ((Get-Command (Join-Path $PSScriptRoot $f)).Parameters.ContainsKey('SaveEventLog')) 'optional minimal EVTX preservation'
}
Check-Window ((Get-Command (Join-Path $PSScriptRoot 'Test-Capture.ps1')).Parameters.ContainsKey('PassThru')) 'verified capture result'
$entry=Join-Path $PSScriptRoot 'Invoke-WindowsValidation.ps1'
$script=Get-Command $entry
Check-Window (-not @($script.ParameterSets|Where-Object { $_.Parameters.Name -contains 'Eicar' -and $_.Parameters.Name -contains 'EicarEventLog' }).Count) 'live and saved EICAR options cannot be combined'
Check-Window ($script.Parameters.ContainsKey('IncludeCustomScan') -and $script.Parameters.ContainsKey('EventsOnly')) 'scan control is separate'
$gates=Get-Content -LiteralPath $entry -Raw -Encoding UTF8
Check-Window ($gates -notmatch '\b(Add|Remove|Set)-MpPreference\b|ValidateExclusions|defender-test\.ps1|validation-loop') 'no policy mutation or exclusion tests'
Check-Window ($gates -match 'if \(\$Eicar\)' -and $gates -notmatch '\$Eicar\s*=\s*\$true') 'live test requires opt-in'
# The caller keeps $run.Report and the digest for every outcome. Run only the
# statements after the final try block, with stand-in results and no Defender.
$tree=[Management.Automation.Language.Parser]::ParseInput($gates,[ref]$null,[ref]$null)
$body=@($tree.EndBlock.Statements)
$lastTry=-1
for ($i=0;$i -lt $body.Count;$i++) { if ($body[$i] -is [Management.Automation.Language.TryStatementAst]) {$lastTry=$i} }
Check-Window ($lastTry -ge 0 -and $lastTry -lt $body.Count-1) 'result statements after the validation run'
$ending=(@($body[($lastTry+1)..($body.Count-1)]|ForEach-Object { $_.Extent.Text }) -join "`n")
$called=@([Management.Automation.Language.Parser]::ParseInput($ending,[ref]$null,[ref]$null).FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true)|
    ForEach-Object { $_.GetCommandName() }|Where-Object { $_ -ne 'Write-Error' })
Check-Window (-not $called.Count) 'result statements call only Write-Error'
$tail=Join-Path $dir 'result-tail.ps1'
[IO.File]::WriteAllText($tail,@'
param([string]$State)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$summary=[pscustomobject]@{Status=$State}
$dir='C:\Synthetic\run';$page='C:\Synthetic\run\index.html';$digest='a'*64;$verification=[pscustomobject]@{Files=3}
'@+"`n"+$ending)
foreach ($state in 'Passed','Review required','Incomplete') {
    $run='stale';$problem=$null
    try { $run=& $tail -State $state 2>&1 } catch { $problem=$_ }
    $errorRows=@($run|Where-Object { $_ -is [Management.Automation.ErrorRecord] })
    $value=@($run|Where-Object { $_ -isnot [Management.Automation.ErrorRecord] })
    Check-Window ($null -eq $problem -and $value.Count -eq 1 -and $value[0] -isnot [string] -and $value[0].Status -eq $state -and
        $value[0].Directory -eq 'C:\Synthetic\run' -and $value[0].Report -like '*index.html' -and $value[0].ManifestSha256 -eq 'a'*64) "caller receives the result object when $state"
    Check-Window ($errorRows.Count -eq [int]($state -ne 'Passed')) "error reported only when not passed ($state)"
    $shell=Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') {'powershell.exe'} elseif ($env:OS -eq 'Windows_NT') {'pwsh.exe'} else {'pwsh'})
    $previous=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        $null=& $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $tail -State $state 2>&1
        $code=$LASTEXITCODE
    } finally { $ErrorActionPreference=$previous }
    Check-Window ($code -eq [int]($state -ne 'Passed')) "process exit code when $state"
}
$global:LASTEXITCODE=0
# Saved event fields reconstructed from the control archive. These checks
# must never read a live log or follow a project path from an event.
. (Join-Path $PSScriptRoot 'validation/ReplayEvidence.ps1')
function New-ReplayExample {
    $id='72475ee6-49ae-47e7-b921-d18fbc584132'
    $folder='DefenderWorkload_'+('f'*32)
    $start=[datetimeoffset]::FromUnixTimeMilliseconds(1772725200300L).UtcDateTime
    $control=@(foreach($i in 0,1) {
        [pscustomobject]@{
            Record=27+$i;Id=1000+$i;Link=$id;HostName='machine.example';When=$start.AddTicks(9932895L*$i)
            Resource=if (!$i) { "file:_D:\Demo\$folder\project\" } else { '' }
        }
    })
    $activity=[pscustomobject]@{
        StartRecord=27;EndRecord=28;StartId=1000;EndId=1001;Link=$id
        Kind='Scan';Outcome='Completed';ElapsedMs=993.2895000000001
    }
    $load=[pscustomobject]@{StartMs=1772725200000L;EndMs=1772725202000L;Folder=$folder;CustomScan=$true}
    [pscustomobject]@{Records=$control;Scan=$activity;Load=$load;Computer='MACHINE';Parent="D:\Demo\$folder"}
}
$sampleControl=New-ReplayExample
Check-Window ((Get-ValidationControl $sampleControl.Records $sampleControl.Scan $sampleControl.Load $sampleControl.Computer $sampleControl.Parent) -eq 993.2895) 'custom scan completed for generated project at original tick precision'
foreach ($edit in @(
    { $c.Records[0].Resource='C:\other\project' }
    { $c.Records[0].Resource+='subdir' }
    { $c.Records[0].Resource=$c.Records[0].Resource.Replace('D:\Demo','D:\Other') }
    { $c.Records[0].Resource='another:_'+$c.Parent+'\project' }
    { $c.Parent='' }
    { $c.Records[1].Link=[guid]::NewGuid().ToString() }
    { $c.Scan.Link=[guid]::NewGuid().ToString() }
    { $c.Records[1].Record=$c.Records[0].Record }
    { $c.Records[0].Record=26 }
    { $c.Records[1].Id=1002 }
    { $c.Scan.Outcome='Cancelled' }
    { $c.Records[0].When=$c.Records[0].When.AddSeconds(-1) }
    { $c.Records[1].When=$c.Records[1].When.AddTicks(1) }
    { $c.Records[1].HostName='machine.other' }
    { $c.Computer='another-machine' }
    { $c.Load.CustomScan=$false }
    { $c.Load.EndMs=$c.Load.StartMs+100 }
    { $c.Scan.ElapsedMs='993.2895' }
    { $c.Records=@($c.Records[0]) }
)) {
    $c=New-ReplayExample
    . $edit
    Expect-Rejected { Get-ValidationControl $c.Records $c.Scan $c.Load $c.Computer $c.Parent } 'reject unrelated or inconsistent scan control'
}
function New-ReplayRun {
    $health=[pscustomobject]@{
        Checked=121;Differences=0;StatusMatched=$true;ActiveBoth=$true;LogWindow=$true
        Changes=0;EventCounts=@();Verified=$true
    }
    $summary=[pscustomobject]@{
        SchemaVersion=1;Status='Passed';Failures=@();Protection=$health
        StartedUtc='2026-03-05T13:00:00.0000000Z';FinishedUtc='2026-03-05T13:05:00.0000000Z'
        Eicar=$null;ResponseSource='Not requested'
        Captures=@(
            [pscustomobject]@{Mode='Mixed';CustomScan=$false;RecordingSha256='a'*64}
            [pscustomobject]@{Mode='Mixed';CustomScan=$true;RecordingSha256='b'*64}
        )
    }
    $members=@(
        [pscustomobject]@{File='ordinary/selected.evtx';Sha256='c'*64}
        [pscustomobject]@{File='temp/DefenderPerf_100.etl';Sha256='a'*64}
        [pscustomobject]@{File='temp/DefenderPerf_200.etl';Sha256='b'*64}
        [pscustomobject]@{File='run-02/control.evtx';Sha256='d'*64}
        foreach ($i in 1,2) {
            foreach ($name in 'DefenderPerf_Replay_3.json','DefenderPerf_Investigation_4.json','capture_123/DefenderPerf_42.json','capture_123/replay/DefenderPerf_Replay_5.json') {
                [pscustomobject]@{File="run-0$i/$name";Sha256='e'*64}
            }
        }
    )
    [pscustomobject]@{Saved=$summary;Files=$members}
}
function New-EventCompanion {
    $record=[pscustomobject]@{
        Log='selected.evtx';Provider='Microsoft-Windows-Windows Defender';Id=1000
        Timestamp='2026-03-05 13:00:00Z';Level=4;Record=92
    }
    $file=[pscustomobject]@{File='selected.evtx';Bytes=69732;Sha256='f'*64;Parser='Event log';Status='Analysed'}
    $bundle=[pscustomobject]@{Events=@($record);Files=@($file)}
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{Kind='Support';BundleType='EVTX';SourceSha256='f'*64}
        SupportBundle=$bundle
    }
    $event=$record.PSObject.Copy()
    $event.Level=[byte]4
    $event | Add-Member NoteProperty Channel 'Microsoft-Windows-Windows Defender/Operational'
    [pscustomobject]@{Report=$report;Events=@($event);Source=[pscustomobject]@{Path='selected.evtx';Bytes=69732;Sha256='f'*64}}
}
$c=New-EventCompanion
Assert-EventCompanion $c.Report $c.Events $c.Source
$c.Report.SupportBundle.Events[0] | Add-Member NoteProperty Channel $c.Events[0].Channel
Assert-EventCompanion $c.Report $c.Events $c.Source
foreach ($edit in @(
    {$c.Report.SupportBundle.Events[0].Record++}
    {$c.Report.SupportBundle.Events[0].Level='4'}
    {$c.Report.SupportBundle.Events[0] | Add-Member NoteProperty Channel 'different'}
    {$c.Report.SupportBundle.Events=@()}
    {$c.Report.SupportBundle.Files[0].Sha256='e'*64}
    {$c.Report.SupportBundle.Files[0].Bytes--}
    {$c.Report.SupportBundle.Files[0].File='other.evtx'}
    {$c.Report.ReportMetadata.SourceSha256='e'*64}
    {$c.Report.ReportMetadata.Kind='Audit'}
)) {
    $c=New-EventCompanion
    . $edit
    Expect-Rejected { Assert-EventCompanion $c.Report $c.Events $c.Source } 'reject a mismatched companion event report'
}
function New-SequenceExample {
    $from=[datetimeoffset]::new((Get-ValidationUtc (New-ReplayRun).Saved.StartedUtc)).ToUnixTimeMilliseconds()
    [pscustomobject]@{
        ReportMetadata=[pscustomobject]@{ComputerName='machine';RecordingStartUnixMs=$from;RecordDuration=42}
        ScanProfile=[pscustomobject]@{StartUnixMs=$from+20;StartRemainderTicks=9999;SpanMs=42321.0001}
        LoadEvidence=[pscustomobject]@{StartMs=$from+250;EndMs=$from+42501}
    }
}
$bounds=(New-ReplayRun).Saved
$sequence=New-ValidationSequence $bounds
$first=New-SequenceExample
Add-ValidationInterval $sequence $first
Check-Window ($sequence.Computer -eq 'machine' -and $sequence.Earliest -eq $first.LoadEvidence.EndMs) 'sequential window includes generation after ETL'
Expect-Rejected { Add-ValidationInterval $sequence $first } 'same workload cannot be counted twice'
$late=New-SequenceExample
$late.ReportMetadata.RecordingStartUnixMs+=42501
$late.ScanProfile.StartUnixMs+=42501
$late.LoadEvidence.StartMs+=42501
$late.LoadEvidence.EndMs+=42501
$late.ReportMetadata.ComputerName='another'
Expect-Rejected { Add-ValidationInterval $sequence $late } 'one computer per run'
$late.ReportMetadata.ComputerName='MACHINE'
Add-ValidationInterval $sequence $late
Check-Window ($sequence.Earliest -eq $late.LoadEvidence.EndMs) 'nonoverlapping captures may touch at a millisecond boundary'
foreach ($edit in @(
    { $c.ReportMetadata.RecordingStartUnixMs-- }
    { $c.ScanProfile.StartUnixMs-=21 }
    { $c.ScanProfile.SpanMs=299980.0001 }
    { $c.ReportMetadata.RecordDuration=301 }
    { $c.LoadEvidence.StartMs-=251 }
    { $c.LoadEvidence.EndMs+=300000 }
    { $c.LoadEvidence.StartMs=$c.LoadEvidence.EndMs }
    { $c.ReportMetadata.ComputerName='' }
    { $c.ScanProfile.StartRemainderTicks=-1 }
    { $c.ScanProfile.StartUnixMs=[string]$c.ScanProfile.StartUnixMs }
)) {
    $c=New-SequenceExample
    . $edit
    Expect-Rejected { Add-ValidationInterval (New-ValidationSequence $bounds) $c } 'require every source interval in sequence'
}
$case=New-ReplayRun
Assert-ValidationRunLayout $case.Saved $case.Files
$case.Saved.Status='Review required'
$case.Saved.Protection.Changes=3
$case.Saved.Protection.Verified=$false
$case.Saved.Protection.EventCounts=@([pscustomobject]@{Id=5007;Count=3})
Assert-ValidationRunLayout $case.Saved $case.Files
$case.Saved.Captures=@()
$case.Files=@($case.Files[0],[pscustomobject]@{File='eicar/pair.evtx';Sha256='b'*64})
$case.Saved.ResponseSource='Saved replay'
$case.Saved.Eicar=[pscustomobject]@{SourceSha256='b'*64}
Assert-ValidationRunLayout $case.Saved $case.Files
$case.Saved.ResponseSource='Fresh test'
$times=[pscustomobject]@{StartUtc='2026-03-05T13:00:00.0000000Z';EndUtc='2026-03-05T13:05:00.0000000Z'}
Check-Window (Test-ValidationResponseWindow $case.Saved $times) 'allow exact fresh test boundaries'
$times.StartUtc='2026-03-05T12:59:59.9999999Z'
Expect-Rejected { Test-ValidationResponseWindow $case.Saved $times } 'a prior detection is not a fresh test'
$case.Saved.ResponseSource='Saved replay'
Check-Window (!(Test-ValidationResponseWindow $case.Saved $times)) 'replaying a prior response is expected'
foreach ($edit in @(
    { $c.Saved.Captures[1].Mode='PowerShell' }
    { $c.Saved.Captures[0].Mode='Unknown' }
    { $c.Saved.Captures[0].CustomScan=$true }
    { $c.Saved.Captures[1].CustomScan=$false }
    { $c.Saved.Captures[1].RecordingSha256='a'*64 }
    { $c.Files[1].Sha256='d'*64 }
    { $c.Files[3].File='run-01/control.evtx' }
    { $c.Files[4].File='run-02/DefenderPerf_Replay_77.json' }
    { $c.Files+=[pscustomobject]@{File='run-03/other.log'} }
    { $c.Files+=[pscustomobject]@{File='temp/other.ETL'} }
    { $c.Files+=[pscustomobject]@{File='ordinary/another.evtx'} }
    { $c.Files+=[pscustomobject]@{File='eicar/pair.evtx'} }
    { $c.Saved.StartedUtc=$c.Saved.FinishedUtc }
    { $c.Saved.FinishedUtc='2026-03-05T13:05:00.0000000' }
    { $c.Saved.Status='Review required' }
    { $c.Saved.Protection.Verified='true' }
    { $c.Saved.Protection.Differences=1 }
    { $c.Saved.Protection.ActiveBoth=1 }
    { $c.Saved.Protection.LogWindow=$false }
    { $c.Saved.Protection.EventCounts=@([pscustomobject]@{Id=5007;Count=1}) }
    { $c.Saved.ResponseSource='Fresh test' }
    { $c.Saved.SchemaVersion='1' }
    { $c.Saved.Failures=@('response issue') }
)) {
    $c=New-ReplayRun
    . $edit
    Expect-Rejected { Assert-ValidationRunLayout $c.Saved $c.Files } 'reject missing or unrelated evidence or an inconsistent summary'
}
$values=[pscustomobject]@{Mode='Mixed';ElapsedMs=993.2895000000001;Count=2;Active=$true;Unknown=$null}
$recomputed=[pscustomobject]@{Mode='Mixed';ElapsedMs=993.2895;Count=2L;Active=$true;Unknown=$null}
Assert-ValidationSummary $values $recomputed
foreach($edit in @(
    { $x.Count='2' },{ $x.Count=3 },{ $x.Active=1 },{ $x.Mode='PowerShell' },
    { $x.ElapsedMs+=0.0001 },{ $x.ElapsedMs+='1' },{ $x.Unknown=0 },
    { $x.ElapsedMs=[double]::NaN },{ $x.PSObject.Properties.Remove('Count') }
)) {
    $x=$values.PSObject.Copy()
    . $edit
    Expect-Rejected { Assert-ValidationSummary $x $recomputed } 'saved values have exact types, counts and timing'
}
$review=Join-Path $PSScriptRoot 'Test-ValidationDirectory.ps1'
Check-Window ((Get-Command $review).Parameters.ContainsKey('RecheckEvidence')) 'separate source verification without a live detector'
Expect-Rejected { & $review -Path $area -ExpectedSha256 $anchor } 'verify directory command rejects modified evidence'
Write-Host "[PASS] $($checks.Count) protection, capture, response, local integrity and validation page checks."
