#Requires -Version 5.1
# Synthetic reports. Neither Defender nor a public web service is contacted.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Version([bool]$Pass,[string]$Case) {
        if (-not $Pass) {throw "Version evidence failed for $Case"}
        $checks.Add($Case)
    }
    function New-VersionTrial([int]$Round=0) {
        $at=1750000000000L+60000*$Round
        $seconds=if ($Round) {8} else {10}
        $cpu=if ($Round) {25} else {45}
        $points=@(for ($i=1;$i -le $seconds;$i++) {
            [pscustomobject]@{AtMs=($at+$i*1000);HostCpu=$cpu;DefenderCpu=8;HostRam=50;Cores=4}
        })
        [pscustomobject]@{
            ReportMetadata=[ordered]@{
                Kind='Benchmark';ComputerName='Version fixture';Platform='Windows';LogicalProcessors=4;PowerShellVersion='7.4'
                GeneratedAt='2026-03-10T18:00:00Z';RecordingStartUnixMs=$at;RecordDuration=$seconds;SampleIntervalSeconds=1
                WorkloadId='Measure';WorkloadHash=('A'*64);SyntheticWorkload=$false;InputCount=1;InputSha256=('B'*64)
                RealTimeProtection=$true;RealTimeProtectionEnd=$true;VersionCheck=1;VersionStartUnixMs=($at-2000)
                VersionEndUnixMs=($at+$seconds*1000+1000);DefenderEngine='4.18.25500.3';DefenderCoreEngine='1.1.25500.1'
                SignatureVersion='1.300.12.0';DefenderEngineEnd='4.18.25500.3';DefenderCoreEngineEnd='1.1.25500.1'
                SignatureVersionEnd='1.300.12.0'
            }
            WorkloadMeasurement=[ordered]@{ElapsedMs=@([double]($seconds*200))*5;Succeeded=$true;Warmup=1}
            PerformanceImpactTable=@()
            ResourceSamples=$points
            ResourceSummary=(Get-DefenderResourceReview -Samples $points -IntervalSeconds 1).Summary
        }
    }
    $a=New-VersionTrial 0
    $b=New-VersionTrial 1
    $updated=New-VersionTrial 1
    $updated.ReportMetadata.DefenderEngineEnd='4.18.25600.1'
    $check=Get-DefenderVerification $a $updated
    Confirm-Version ($check.Verdict -eq 'Inconclusive' -and $null -eq $check.ElapsedReductionPct) 'platform change with apparently faster task'
    Confirm-Version ($check.HostAssessment.Outcome -eq 'Inconclusive' -and $null -eq $check.HostAssessment.CpuDropPoints) 'platform change with apparently lower host CPU'
    Confirm-Version ($check.Versions.State -eq 'Changed' -and ($check.Reasons -match 'versions changed')) 'change during current measurement'
    Confirm-Version ($check.Versions.Rows[0].CurrentEnd -ceq '4.18.25600.1' -and $check.Versions.Rows[0].WithinCurrent) 'changed component survives'
    $ok=Get-DefenderVerification $a $b
    Confirm-Version ($ok.Versions.State -eq 'Matched' -and $ok.Verdict -eq 'Faster' -and $ok.ElapsedReductionPct -eq 20) 'matching paired versions'
    Confirm-Version ($ok.HostAssessment.Outcome -eq 'Better') 'matching paired host measurements'
    $copy=$ok.Versions|ConvertTo-Json -Depth 10|ConvertFrom-Json
    Confirm-Version ($null -eq $copy.Issue -and $copy.State -eq 'Matched') 'match reason stays null in saved comparisons'
    $savedCheck=Get-DefenderVersionEvidence $a|ConvertTo-Json -Depth 10|ConvertFrom-Json
    Confirm-Version ($null -eq $savedCheck.Rows[0].StatusValue) 'absent endpoint value serialises as null'
    $fields='DefenderEngine','DefenderCoreEngine','SignatureVersion'
    $names='Platform','Engine','Intelligence'
    for ($i=0;$i -lt 3;$i++) {
        $field=$fields[$i]
        $end=$field+'End'
        $other=New-VersionTrial 1
        $other.ReportMetadata[$field]=$other.ReportMetadata[$end]='1.2.3.4'
        $diff=Get-DefenderVerification $a $other
        $row=$diff.Versions.Rows[$i]
        Confirm-Version ($diff.Versions.State -eq 'Changed' -and $row.Component -ceq $names[$i] -and $row.BetweenRuns) "$field change between runs"
        Confirm-Version (!$row.WithinCurrent -and !$row.WithinBaseline -and $null -eq $diff.ElapsedReductionPct) "$field endpoints stay stable"
        $gap=New-VersionTrial
        $gap.ReportMetadata.Remove($end)
        $incomplete=Get-DefenderVerification $gap $b
        Confirm-Version ($incomplete.Versions.State -eq 'Incomplete' -and $incomplete.Verdict -eq 'Inconclusive') "missing $end"
        foreach ($arg in @('', '1.2.3', '1.2.3.4 ', "1.2.3.4$([char]10)", '01.2.3.4', '99999999999.0.0.1', 'N/A', 'not recorded', 12, $true, @{value='1.2.3.4'}, $null)) {
            $bad=New-VersionTrial 1
            $bad.ReportMetadata[$field]=$arg
            $ev=Get-DefenderVerification $a $bad
            Confirm-Version ($ev.Versions.State -eq 'Incomplete' -and $null -eq $ev.Versions.Rows[$i].CurrentStart -and $null -eq $ev.ElapsedReductionPct) "invalid $field value"
        }
        $bad.ReportMetadata[$field]=@($a.ReportMetadata[$field])
        Confirm-Version ((Get-DefenderVerification $a $bad).Versions.State -eq 'Incomplete') "array in $field"
    }
    foreach ($case in @(
        @('VersionStartUnixMs',1750000060001L),@('VersionEndUnixMs',1750000067999L),@('VersionStartUnixMs','1'),
        @('VersionEndUnixMs',0),@('VersionEndUnixMs',1750000068000.5),@('VersionCheck','1'),@('VersionCheck',$false),@('VersionCheck',2))) {
        $bad=New-VersionTrial 1
        $bad.ReportMetadata[$case[0]]=$case[1]
        $ev=Get-DefenderVerification $a $bad
        Confirm-Version ($ev.Versions.State -eq 'Incomplete' -and $null -eq $ev.ElapsedReductionPct) "invalid check $($case[0])"
    }
    $oldA=New-VersionTrial
    $oldB=New-VersionTrial 1
    foreach ($v in $oldA,$oldB) {
        foreach ($field in $fields) { $v.ReportMetadata.Remove($field);$v.ReportMetadata.Remove($field+'End') }
        foreach ($field in 'VersionCheck','VersionStartUnixMs','VersionEndUnixMs') { $v.ReportMetadata.Remove($field) }
    }
    $old=Get-DefenderVerification $oldA $oldB
    Confirm-Version ($old.Versions.State -eq 'Unrecorded' -and $old.Verdict -eq 'Faster' -and !$old.Versions.Rows.Count) 'legacy comparison reports the gap explicitly'
    Confirm-Version ((Get-DefenderVerification $oldA $b).Verdict -eq 'Inconclusive') 'only one observation pair'
    $oldB.ReportMetadata.SignatureVersion='1.300.12.0'
    $single=Get-DefenderVersionEvidence $oldB
    Confirm-Version ($single.State -eq 'Snapshot' -and $single.Rows[2].Start -ceq '1.300.12.0' -and !$single.Rows[2].End) 'older metadata supplies only a snapshot'
    $snapshot=@{ReportMetadata=@{Kind='Diagnostics'};Endpoint=@{Status=@{AMProductVersion='4.18.25500.3';AMEngineVersion='1.1.25500.1';AntivirusSignatureVersion='1.300.12.0'}}}
    $facts=Get-DefenderVersionEvidence $snapshot
    Confirm-Version ($facts.State -eq 'Snapshot' -and $facts.Rows[0].Start -eq '4.18.25500.3' -and $facts.Rows[1].Start -eq '1.1.25500.1') 'product and scanning engine are separate'
    $snapshot.ReportMetadata.Redacted=$true
    Confirm-Version (!(Get-DefenderVersionEvidence $snapshot).Rows.Count) 'no version reconstruction for redacted views'
    $contradiction=New-VersionTrial 1
    $contradiction|Add-Member NoteProperty Endpoint @{Status=@{AMEngineVersion='1.1.1.1'}}
    $disagreement=Get-DefenderVersionEvidence $contradiction
    Confirm-Version ($disagreement.Rows[1].State -eq 'Conflict' -and $disagreement.State -eq 'Incomplete') 'endpoint and benchmark metadata disagree'
    Confirm-Version ((Get-DefenderVerification $a $contradiction).Verdict -eq 'Inconclusive') 'conflicting source blocks directional result'
    $dir=[IO.Directory]::CreateDirectory((Join-Path $Root ('versions-'+[guid]::NewGuid().ToString('N')))).FullName
    if ($env:OS -eq 'Windows_NT') {
        $state=@{Calls=0;Sampler=0}
        function Get-MpComputerStatus {
            $state.Calls++
            [pscustomobject]@{AMProductVersion='4.18.25500.3';AMEngineVersion='1.1.25500.1'
                AntivirusSignatureVersion=if ($state.Calls -eq 1) {'1.300.12.0'} else {'1.300.13.0'}
                RealTimeProtectionEnabled=$true;ComputerID='never-publish-this'}
        }
        function Start-DefenderSampler { $state.Sampler++ }
        $test=Measure-MsDefenderWorkload -WorkloadId 'Paired sample' -OutputPath $dir -Warmup 1 -Iterations 3 -Workload {Start-Sleep -Milliseconds 5}
        $sample=Read-DefenderReport $test.JsonReport
        $result=Get-DefenderVersionEvidence $sample
        Confirm-Version ($state.Calls -eq 2 -and $state.Sampler -eq 1) 'two status reads outside timed repetitions'
        Confirm-Version ($result.State -eq 'Changed' -and $result.Clock -eq 'Covered') 'readings bracket the measurement'
        Confirm-Version ($result.Rows[2].Start -ceq '1.300.12.0' -and $result.Rows[2].End -ceq '1.300.13.0') 'captured actual start and end'
        Confirm-Version ([IO.File]::ReadAllText($test.JsonReport) -notmatch 'never-publish-this') 'no unrelated status data'
        function Get-MpComputerStatus { throw 'unavailable' }
        $lost=Read-DefenderStatusPoint
        Confirm-Version ($null -eq $lost.RealTimeProtection -and !$lost.DefenderCoreEngine -and $lost.AtMs) 'read failure cannot assert protection or engine'
    }
    $x=New-VersionTrial 1
    $x.ReportMetadata.DefenderEngine=$x.ReportMetadata.DefenderEngineEnd='4.18.25600.1'
    $incomplete=New-VersionTrial 1
    $incomplete.ReportMetadata.VersionStartUnixMs=1750000060001L
    foreach ($field in 'WorkloadMeasurement','Endpoint','ReportMetadata','VersionReference') {
        $raw=New-VersionTrial 1
        if ($field -in 'Endpoint','VersionReference') { $raw|Add-Member NoteProperty $field @{} }
        $json=($raw|ConvertTo-Json -Depth 10).Replace('"'+$field+'"','"'+$field.ToLowerInvariant()+'"')
        $failed=$false
        try { $null=ConvertFrom-DefenderReportJson $json 'mixed.json' } catch { $failed=$_.Exception.Message -like '*field casing*' }
        Confirm-Version $failed "reject mixed case $field before report projection"
        $rejected=Join-Path $dir ($field+'.html')
        $failed=$false
        try { $null=Write-DefenderDashboard -Reports @((ConvertFrom-Json $json)) -OutputPath $rejected }
        catch { $failed=$_.Exception.Message -like '*field casing*' }
        Confirm-Version ($failed -and !(Test-Path -LiteralPath $rejected)) "reject mixed case $field before HTML normalisation"
    }
    $missingEnd=New-VersionTrial 1
    $missingEnd.ReportMetadata.Remove('RealTimeProtectionEnd')
    $disabled=New-VersionTrial 1
    $disabled|Add-Member NoteProperty Endpoint @{Status=@{RealTimeProtectionEnabled=$false}}
    $short=New-VersionTrial 1
    $short.ReportMetadata.RecordDuration=1
    $short.ReportMetadata.VersionEndUnixMs=$short.ReportMetadata.RecordingStartUnixMs+1000
    $short.ResourceSamples=@()
    $misnamed=New-VersionTrial 1
    $misnamed.ReportMetadata.Remove('VersionCheck')
    $misnamed.ReportMetadata['versionCheck']=1
    $statusAlias=New-VersionTrial 1
    $statusAlias|Add-Member NoteProperty Endpoint @{Status=@{amEngineVersion='1.1.1.1'}}
    $misnamedVersion=New-VersionTrial 1
    $misnamedVersion.ReportMetadata.Remove('DefenderCoreEngine')
    $misnamedVersion.ReportMetadata['defenderCoreEngine']='1.1.25500.1'
    $invalidTrials=@($missingEnd,$disabled,$short,$misnamed,$statusAlias,$misnamedVersion)
    foreach ($case in $invalidTrials) {
        $v=Get-DefenderVerification $a $case
        Confirm-Version ($v.Versions.State -eq 'Incomplete' -and $v.Verdict -eq 'Inconclusive' -and $null -eq $v.ElapsedReductionPct) 'reject contradictory or misnamed boundary evidence'
        Confirm-Version ($v.HostAssessment.Outcome -eq 'Inconclusive') 'host outcome withheld when protection or timing conflicts'
    }
    Confirm-Version ((Get-DefenderVersionEvidence $short).Clock -eq 'Timing mismatch') 'coverage cannot be shorter than the measured task even without raw samples'
    Confirm-Version ((Get-DefenderVersionEvidence $disabled).Protection -eq 'Conflict') 'retain contradictory protection state'
    Confirm-Version ((Get-DefenderVersionEvidence $missingEnd).Protection -eq 'Missing') 'require final real-time protection'
    $inputPaths=@(foreach ($record in (@($a,$b,$updated,$x,$incomplete,$contradiction,$oldA,$oldB)+$invalidTrials)) {
        $path=Join-Path $dir ([guid]::NewGuid().ToString('N')+'.json')
        [IO.File]::WriteAllText($path,($record|ConvertTo-Json -Depth 15))
        $path
    })
    $reviewOptions=@{
        Ticket='Synthetic';Owner='Tester';Decision='Keep';Reason='Timing';ReviewBy=[datetimeoffset]::UtcNow.AddDays(1)
        BaselineReport=$inputPaths[0];OutputPath=$dir;RollbackPlan='Return to the earlier workload.'
    }
    # Reject a change in instrumentation even when the two workloads and
    # protection versions match and the observed distributions do not overlap.
    $modeReports=@(foreach ($mode in 'Standard','Clock','Scans.Light') {
        $base=New-VersionTrial 0
        $repeat=New-VersionTrial 1
        $base.ReportMetadata.TrialCapture=$repeat.ReportMetadata.TrialCapture=$mode
        $match=Get-DefenderVerification $base $repeat
        Confirm-Version ($match.Verdict -eq 'Faster' -and $match.HostAssessment.Outcome -eq 'Better' -and
            $match.BaselineCapture -ceq $mode -and $match.CurrentCapture -ceq $mode) "matched $mode"
        foreach ($other in 'Standard','Clock','Scans.Light','Unspecified','Invalid','scans.light','',$null,7,@('Clock')) {
            if ($other -is [string] -and $mode -ceq $other) {continue}
            $badRun=New-VersionTrial 1
            $badRun.ReportMetadata.TrialCapture=$other
            $different=Get-DefenderVerification $base $badRun
            Confirm-Version ($different.Verdict -eq 'Inconclusive' -and $null -eq $different.ElapsedReductionPct -and
                $different.HostAssessment.Outcome -eq 'Inconclusive' -and ($different.Reasons -match 'capture')) "different or invalid mode for $mode"
        }
        $oldRun=Get-DefenderVerification $base $b
        Confirm-Version ($oldRun.Verdict -eq 'Inconclusive' -and $oldRun.CurrentCapture -eq 'Unspecified') "legacy vs $mode"
        $base
        $repeat
    })
    $alias=New-VersionTrial 1
    $alias.ReportMetadata.trialCapture='Standard'
    Confirm-Version ((Get-DefenderVerification $alias $alias).CurrentCapture -eq 'Invalid') 'wrong capture key'
    $badMode=New-VersionTrial 1
    $badMode.ReportMetadata.TrialCapture='not-a-valid-mode'
    Confirm-Version ((Get-DefenderVerification $badMode $badMode).Verdict -eq 'Inconclusive') 'same invalid modes'
    $modeFiles=@(foreach ($item in (@($a,$b)+$modeReports+@($alias,$badMode))) {
        $file=Join-Path $dir ([guid]::NewGuid().ToString('N')+'.json')
        [IO.File]::WriteAllText($file,($item|ConvertTo-Json -Depth 15))
        $file
    })
    $null=Export-MsDefenderDashboard -ReportPath $modeFiles -OutputPath (Join-Path $Root 'capture-modes.html') -Force
    $safeModes=Export-MsDefenderDashboard -ReportPath $modeFiles -OutputPath (Join-Path $Root 'capture-hidden.html') -Force -Redact
    Confirm-Version (-not [IO.File]::ReadAllText($safeModes.FullName).Contains('not-a-valid-mode')) 'no unchecked capture strings in redaction'
    $mismatchOptions=$reviewOptions.Clone()
    $mismatchOptions.BaselineReport=$modeFiles[6]
    $refused=$false
    try { $null=New-MsDefenderReview -ReportPath $modeFiles[3] @mismatchOptions }
    catch { $refused=$_.Exception.Message -like '*faster, matched*' }
    Confirm-Version $refused 'removing the recording can never authorise keep'
    # Repeated keys collapse to the final value on common JSON readers.
    # An ambiguous source must never reach comparison or the Keep workflow.
    $clean=$modeReports[0]|ConvertTo-Json -Depth 15 -Compress
    $corrupt=Join-Path $dir 'ambiguous.json'
    $mismatchOptions.BaselineReport=$corrupt
    foreach ($pair in @(
        @('"TrialCapture":','"TrialCapture":"Scans.Light","TrialCapture":'),
        @('"TrialCapture":','"Trial\u0043apture":"Scans.Light","TrialCapture":'),
        @('"ReportMetadata":','"ReportMetadata":{"TrialCapture":"Clock"},"ReportMetadata":'),
        @('"Warmup":','"Warmup":2,"Warmup":'),
        @('"HostCpu":','"HostCpu":7,"HostCpu":')
    )) {
        $raw=$clean.Replace($pair[0],$pair[1])
        [IO.File]::WriteAllText($corrupt,$raw)
        $blocked=$false
        try { $null=Read-DefenderReport $corrupt }
        catch { $blocked=$_.Exception.Message -like '*benchmark*keys*' }
        Confirm-Version ($raw -cne $clean -and $blocked) "reject duplicate benchmark member $($pair[0])"
        $blocked=$false
        try { $null=New-MsDefenderReview -ReportPath $modeFiles[3] @mismatchOptions }
        catch { $blocked=$_.Exception.Message -like '*benchmark*keys*' }
        Confirm-Version $blocked 'ambiguous source rejected before keep'
    }
    $quoted=$modeReports[0]|ConvertTo-Json -Depth 15|ConvertFrom-Json
    $quoted.ReportMetadata.WorkloadId='Text "TrialCapture":"Scans.Light" with [brackets] and colon'
    [IO.File]::WriteAllText($corrupt,($quoted|ConvertTo-Json -Depth 15))
    Confirm-Version ((Read-DefenderReport $corrupt).ReportMetadata.TrialCapture -ceq 'Standard') 'quoted text is not a repeated key'
    foreach ($i in 8..13) {
        $refused=$false
        try { $null=New-MsDefenderReview -ReportPath $inputPaths[$i] @reviewOptions }
        catch { $refused=$_.Exception.Message -like '*faster, matched*' }
        Confirm-Version $refused "recording $i cannot authorise a keep decision"
    }
    $html=Export-MsDefenderDashboard -ReportPath $inputPaths -OutputPath (Join-Path $Root 'version-changes.html') -Force
    $safe=Export-MsDefenderDashboard -ReportPath $inputPaths -OutputPath (Join-Path $Root 'version-hidden.html') -Force -Redact
    Confirm-Version ([IO.File]::ReadAllText($safe.FullName) -notmatch '4\.18\.25|1\.300\.12|Version fixture') 'redacted HTML withholds component versions'
    foreach ($redact in $false,$true) {
        $book=Export-MsDefenderWorkbook -ReportPath $inputPaths -OutputPath (Join-Path $dir "sample-$redact.xlsx") -Redact:$redact
        $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
        function Read-VersionPart([string]$Part) {
            $reader=[IO.StreamReader]::new($archive.GetEntry($Part).Open())
            try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        try {
            $tabs=@((Read-VersionPart 'xl/workbook.xml').workbook.sheets.sheet.name)
            if ($redact) {
                Confirm-Version (!($tabs -match '^Version')) 'no version sheets for private aliases'
                continue
            }
            foreach ($tab in 'VersionChecks','VersionChanges') {
                $idx=[array]::IndexOf($tabs,$tab)+1
                Confirm-Version ($idx -gt 0) "include $tab"
                $rows=(Read-VersionPart "xl/worksheets/sheet$idx.xml").worksheet.sheetData.row
                Confirm-Version ($rows.Count -eq 40 -and $rows[-1].c[-1].v -eq 14) "preserve all inputs for $tab"
                if ($tab -eq 'VersionChanges') {
                    Confirm-Version ($rows[1].InnerText -match 'Matched' -and $rows[4].InnerText -match 'Changed' -and $rows[10].InnerText -match 'Incomplete') 'version decisions in workbook'
                } else {
                    Confirm-Version ($rows[1].InnerText -match '4\.18\.25500' -and $rows[7].InnerText -match '4\.18\.25600') 'version coverage in workbook'
                }
            }
        } finally { $archive.Dispose() }
    }
    $captureBook=Export-MsDefenderWorkbook -ReportPath $modeFiles[6],$modeFiles[3],$modeFiles[7] -OutputPath (Join-Path $dir 'modes.xlsx')
    $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($captureBook.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        $tabs=@((Read-VersionPart 'xl/workbook.xml').workbook.sheets.sheet.name)
        $idx=1+[array]::IndexOf($tabs,'BenchmarkChanges')
        $rows=(Read-VersionPart "xl/worksheets/sheet$idx.xml").worksheet.sheetData.row
        $columns=@($rows[0].c | ForEach-Object {$_.is.t.InnerText})
        foreach ($field in 'Timing','Outcome','BaselineCapture','CurrentCapture','TimingReasons') {
            $column=[array]::IndexOf($columns,$field)
            $expected=@{Timing='Inconclusive';Outcome='Inconclusive';BaselineCapture='Scans.Light';CurrentCapture='Standard'
                TimingReasons='Different or invalid trial capture modes.'}[$field]
            Confirm-Version ($column -ge 0) "capture column $field"
            $ref=$rows[0].c[$column].r -replace '1$','2'
            $cell=@($rows[1].c|Where-Object r -eq $ref)
            Confirm-Version ($cell.Count -eq 1 -and $cell[0].InnerText -ceq $expected) "capture workbook $field"
        }
        Confirm-Version ($rows[-1].c[[array]::IndexOf($columns,'Timing')].InnerText -ceq 'Faster') 'same capture in workbook'
    } finally { $archive.Dispose() }
    Write-Host "[PASS] $($checks.Count) Defender component version checks."
} $OutputRoot
