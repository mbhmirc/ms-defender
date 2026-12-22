#Requires -Version 5.1
# A larger ETL replay can prove additional scans only when there is a matching
# recording and an inventory. No path from a report is opened.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Workload([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Workload replay failed for $Test"}
        $checks.Add($Test)
    }
    $dir=[IO.Directory]::CreateDirectory((Join-Path $Root ('inventory-'+[guid]::NewGuid().ToString('N')))).FullName
    $leaf='DefenderWorkload_'+('a'*32)
    $folder="D:\Demo\$leaf"
    $helper="$folder\defender-workload-helper.exe"
    $other="D:\Other\$leaf\defender-workload-helper.exe"
    # Full Unicode casing would fold these to one path in a browser.
    $file="$folder\app\stra$([char]0xDF)e.obj"
    $second="$folder\app\strasse.obj"
    $private="$folder\cache\unseen-private.json"
    $epoch=[datetimeoffset]::Parse('2026-03-05T00:00:00Z')
    $ms=$epoch.ToUnixTimeMilliseconds()
    $start=$epoch.ToFileTime()+7500L
    $receipt=[pscustomobject]@{
        Mode='nativeexe';Leaf=$leaf;Files=@($file,$second,$private);StartMs=$ms+200;EndMs=$ms+1200
        Children=2;Bytes=400;NativeHelper=$true;CleanupVerified=$true
    }
    function Add-TimedScan([string]$Path,[long]$Offset,[string]$Process=$helper,[string]$Skip='Not skipped') {
        [pscustomobject]@{Path=$Path;ProcessPath=$Process;StartTime=$start+$Offset;Duration=14000L;SkipReason=$Skip;ScanType='RealTimeScan'}
    }
    $raw=[pscustomobject]@{
        Overview=@{StartTime=$start;EndTime=$start+30000000L;RealTimeScans=8;FileScans=0;OnDemandScans=0;ProcessScans=0;SkipScanCount=1}
        TopScans=@(
            Add-TimedScan $file 2800000
            Add-TimedScan $second.ToUpperInvariant() 4600000 $other
            Add-TimedScan "$folder\app\absent.obj" 8000000
            Add-TimedScan $file 9500000 $helper 'Optimization'
            Add-TimedScan $file 12000000
            Add-TimedScan $file 1991400
            Add-TimedScan ('\\?\'+$file) 1992600
            Add-TimedScan "D:\Other\$leaf\app\strasse.obj" 7100000
        )
    }
    $inventory=New-DefenderWorkloadInventory $receipt
    $encoded=ConvertTo-Json $inventory -Depth 10
    Confirm-Workload ($inventory.PathHashes.Count -eq 3 -and $inventory.HelperHash.Length -eq 64 -and $inventory.Sha256.Length -eq 64 -and $encoded -notmatch 'Demo|\.obj|private|defender-workload-helper') 'only canonical path digests retained'
    $receipt.Files=@($second,$file.ToUpperInvariant(),$private)
    Confirm-Workload ((New-DefenderWorkloadInventory $receipt).Sha256 -eq $inventory.Sha256) 'stable identity despite case and order'
    $receipt.Files+=@("D:\Other\$leaf\app\three.obj")
    $rejected=$false
    try {New-DefenderWorkloadInventory $receipt | Out-Null} catch { $rejected=$true }
    Confirm-Workload $rejected 'same directory name under a different parent'
    $receipt.Files=@($file,$second,$private)
    $replay=ConvertFrom-DefenderTrace $raw 'Example' 3 1 0 'test.etl' 50000
    $replay.SourceInfo | Add-Member NoteProperty Format 'ETL'
    $replay.SourceInfo | Add-Member NoteProperty Sha256 ('a'*64)
    $scans=@($replay.TopScanContexts)
    $processes=@(@{ProcessPath=$helper},@{ProcessPath=$other},@{ProcessPath='C:\Tools\builder.exe'})
    $proof=Get-LoadEvidence $receipt $scans $ms 3 -Inventory $inventory -Processes $processes
    Confirm-Workload ($proof.MatchedCount -eq 1 -and $proof.InventorySha256 -eq $inventory.Sha256) 'ranked result linked to inventory'
    Confirm-Workload ($proof.Helper.ThisRun -eq 1 -and $proof.Helper.Other -eq 1 -and $proof.Helper.MatchedScans -eq 1) 'path-bound helper evidence'
    $old=Get-WorkloadHelperEvidence -Load $proof -Processes $processes -Scans $scans
    Confirm-Workload ($old.ThisRun -eq 1 -and $old.Other -eq 1 -and $old.Method -eq 'Matched file directory') 'older reports use the directory of a matched target'
    $receipt.NativeHelper=$false
    $receipt.Mode='PowerShell'
    $pw=Get-LoadEvidence $receipt $scans $ms 3 -Processes $processes
    Confirm-Workload ($pw.Helper.ThisRun -eq 0 -and $pw.Helper.Other -eq 2 -and $pw.Helper.MatchedScans -eq 0) 'other helpers do not change a PowerShell-only receipt'
    $receipt.NativeHelper=$true
    $receipt.Mode='NativeExe'
    $missing=$scans[0].PSObject.Copy()
    $missing.SkipReason=$null
    Confirm-Workload ((Get-LoadEvidence $receipt @($missing) $ms 3).MatchedCount -eq 0) 'unconfirmed skip state excluded'
    $missing.SkipReason='Not skipped'
    $missing.DurationMs=0
    Confirm-Workload ((Get-LoadEvidence $receipt @($missing) $ms 3).MatchedCount -eq 0) 'no duration cannot establish a measured scan'
    $audit=[pscustomobject]@{
        ReportMetadata=@{Kind='Audit';ComputerName='Example';Demo=$true;SyntheticWorkload=$true;RecordingSha256=('A'*64)
            SyntheticWorkloadMode='NativeExe';CustomScanRequested=$false;AttributionStatus='Generated files observed'
            RecordDuration=3;RecordingStartUnixMs=$ms;GeneratedAt='2026-03-05 00:00:00';TopN=1;MinDurationMs=0}
        TopScanContexts=$scans;PerformanceImpactTable=$replay.PerformanceImpactTable
        LoadEvidence=$proof;WorkloadInventory=$inventory;TopProcesses=$processes
    }
    $first=Save-DefenderReport $audit $dir 'audit'
    $secondFile=Save-DefenderReport $replay $dir 'replay'
    $joined=Join-MsDefenderTrace -AuditPath $first.JsonReport -ReplayPath $secondFile.JsonReport -OutputPath $dir
    $r=Read-DefenderReport $joined.JsonReport
    $expanded=$r.LoadReplay
    Confirm-Workload ($r.TraceLink.RequestedStartMs -eq -0.75 -and $r.TraceLink.WorkloadStartMs -eq 199.25 -and $r.TraceLink.WorkloadEndMs -eq 1199.25) 'original FILETIME fraction applied to the audit and workload clocks'
    Confirm-Workload ($expanded.Examined -eq 8 -and $expanded.MatchedCount -eq 3 -and $expanded.DistinctFiles -eq 2 -and $expanded.HelperScans -eq 2) 'deeper file and helper matches counted separately'
    Confirm-Workload ((($expanded.Matches | ForEach-Object Rank) -join ',') -eq '1,2,7' -and $expanded.Matches[2].OffsetMs -eq 199.26) 'sub-millisecond origin at a half-open workload boundary'
    Confirm-Workload ($expanded.Rejected.OtherTarget -eq 2 -and $expanded.Rejected.OutsideWindow -eq 2 -and $expanded.Rejected.Skipped -eq 1) 'unlisted sibling, duplicate leaf, outside window and skipped records'
    Confirm-Workload ($r.LoadEvidence.MatchedCount -eq 1 -and $r.LoadEvidence.Examined -eq 1 -and $expanded.TotalMs -eq 4.2) 'deep results never overwrite initial ranking'
    Confirm-Workload ($null -eq (Get-Prop $r WorkloadInventory) -and -not [IO.File]::ReadAllText($first.HtmlReport).Contains($inventory.PathHashes[0]) -and [IO.File]::ReadAllText($joined.HtmlReport) -notmatch 'unseen-private') 'no raw manifest pass-through'
    Copy-Item -LiteralPath $joined.HtmlReport -Destination (Join-Path $Root 'verified-workload.html') -Force
    Copy-Item -LiteralPath $joined.JsonReport -Destination (Join-Path $Root 'verified-workload.json') -Force
    # Export an actual inventory-linked investigation. Retain the independent
    # audit and replay ranks, count and precise offsets in the workbook.
    $book=Export-MsDefenderWorkbook -ReportPath $joined.JsonReport -OutputPath (Join-Path $dir 'verified.xlsx')
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
    function Get-TestSheet([string]$Part) {
        $reader=[io.streamreader]::new($archive.GetEntry($Part).Open())
        try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    try {
        $tabs=@((Get-TestSheet 'xl/workbook.xml').workbook.sheets.sheet.name)
        $index=[array]::IndexOf($tabs,'LoadReplay')+1
        $summary=(Get-TestSheet "xl/worksheets/sheet$index.xml").worksheet.sheetData.row
        Confirm-Workload ($summary.Count -eq 2 -and $summary[0].c[2].InnerText -eq 'Examined' -and
            $summary[1].c[2].v -eq '8') 'expanded workload sample size'
        $index=[array]::IndexOf($tabs,'ReplayMatches')+1
        $details=(Get-TestSheet "xl/worksheets/sheet$index.xml").worksheet.sheetData.row
        Confirm-Workload ($details.Count -eq 4 -and $details[3].c[2].v -eq '7' -and
            $details[3].c[3].v -eq '199.26') 'deep matches retain clock precision'
    } finally { $archive.Dispose() }
    $edits=[ordered]@{
        filesAcross={ $copy.LoadEvidence.Files=2
            $copy.TopScanContexts[0].TargetPath=$copy.TopScanContexts[0].TargetPath -replace '[^\\]+$', 'third.obj'
            $copy.LoadEvidence.Matches[0].File='third.obj' }
        custom={ $copy.LoadEvidence.CustomScan='false' }
        profileTotal={ $copy.ScanProfile.ReportedTotal=20 }
        recordedSkip={ $copy.ScanProfile.ReportedSkipped=2 }
        stateCounts={ $copy.ScanProfile.Skipped=2; $copy.ScanProfile.Measured=6 }
        gap={ $copy.ScanProfile.Timed=6; $copy.ScanProfile.Untimed=1 }
        peak={ $copy.ScanProfile.PeakParallel++ }
        busy={ $copy.ScanProfile.BusyMs+=0.0001 }
        percentile={ $copy.ScanProfile.P95Ms+=1 }
        lostProcess={ $copy.TopScanContexts[0].PSObject.Properties.Remove('ProcessImage')
            $hit=$copy.LoadEvidence.Matches[0]; $hit.PSObject.Properties.Remove('Process')
            $hit | Add-Member NoteProperty Debug 'extra' }
        absentSibling={ $copy.ScanProfile.Rows[3].Target=$copy.ScanProfile.Rows[2].Target }
        absentInitial={ $copy.ScanProfile.Rows[3].Target="$folder\app\third.obj"
            $copy.TopScanContexts[0].TargetPath=$copy.ScanProfile.Rows[3].Target
            $copy.TopScanContexts[0].ProcessPath='D:\Tools\test.exe'
            $copy.TopScanContexts[0].ProcessImage='test.exe'
            $copy.LoadEvidence.Matches=@(); $copy.LoadEvidence.MatchedCount=0; $copy.LoadEvidence.Verdict='Inconclusive'
            $copy.ReportMetadata.AttributionStatus='Inconclusive'; $copy.LoadEvidence.Helper.MatchedScans=0
            $copy.LoadEvidence.Rejected.OtherTarget=1 }
        hidden={ $deep=$copy.LoadReplay; $deep.Matches=$deep.Matches[0,1]; $deep.MatchedCount=2; $deep.TotalMs=2.8
            $deep.HelperScans=1; $deep.Rejected.OtherTarget++ }
        hiddenRank={ $initial=$copy.LoadEvidence; $initial.Matches=@(); $initial.MatchedCount=0; $initial.Verdict='Inconclusive'
            $copy.ReportMetadata.AttributionStatus=$initial.Verdict
            $initial.Helper.MatchedScans=0; $initial.Rejected.OtherTarget++ }
        missing={ $copy.LoadReplay.Rejected.OtherTarget--; $copy.LoadReplay.Rejected.MissingTime++ }
        reasons={ $copy.LoadReplay.Rejected.OutsideWindow--; $copy.LoadReplay.Rejected.Skipped++ }
        helperRow={ $copy.LoadEvidence.Helper.ThisRun=2; $copy.LoadEvidence.Helper.Other=0 }
        helperMethod={ $copy.LoadEvidence.Helper.Method='Unresolved' }
        metaMode={ $copy.ReportMetadata.SyntheticWorkloadMode='Mixed' }
        requested={ $copy.ReportMetadata.CustomScanRequested=$true }
        attribution={ $copy.ReportMetadata.AttributionStatus='Inconclusive' }
        rawFlag={ $copy.LoadEvidence.CustomScan=$true }
        mode={ $copy.LoadEvidence.Mode='PowerShell' }
        samples={ $copy.TraceLink.SamplesOutside=1 }
        replayLimit={ $copy.TraceLink.ReplayScanLimit=1 }
        dateToken={ $copy.LoadEvidence.StartMs=@($copy.LoadEvidence.StartMs) }
        repeated={ $copy.LoadReplay.Matches[1].Rank=1 }
        swapped={ $copy.LoadReplay.Matches=$copy.LoadReplay.Matches[2,1,0] }
        stale={ $copy.LoadReplay.Matches[2].Rank=6 }
        target={ $copy.LoadReplay.Matches[0].File='other.obj' }
        process={ $copy.LoadReplay.Matches[1].Process='different.exe' }
        type={ $copy.LoadReplay.Matches[0].Type='Other' }
        instant={ $copy.LoadReplay.Matches[2].OffsetMs+=0.0001 }
        duration={ $copy.LoadReplay.Matches[0].DurationMs+=0.0001 }
        status={ $copy.ScanProfile.Rows[0].State='Skipped' }
        early={ $copy.ScanProfile.Rows[6].OffsetMs=199.2499; $copy.LoadReplay.Matches[2].OffsetMs=199.2499 }
        cutoff={ $copy.ScanProfile.Rows[6].OffsetMs=1199.25; $copy.LoadReplay.Matches[2].OffsetMs=1199.25 }
        moved={ $copy.ScanProfile.Rows[1].Target=$copy.ScanProfile.Rows[1].Target.Replace('DEMO','BAD') }
        helper={ $copy.LoadReplay.Matches[1].Helper=$true; $copy.LoadReplay.HelperScans++ }
        rejected={ $copy.LoadReplay.Rejected.OtherTarget++ }
        hash={ $copy.LoadReplay.InventorySha256='B'*64 }
        total={ $copy.LoadReplay.TotalMs+=0.0001 }
        count={ $copy.LoadReplay.DistinctFiles++ }
        coverage={ $copy.LoadReplay.Coverage='Partial' }
        span={ $copy.TraceLink.WorkloadStartMs=198 }
        anchor={ $copy.TraceLink.RecordingSha256='C'*64 }
        inventory={ $copy.LoadEvidence.Files=1 }
        overlap={ $copy.LoadEvidence.OverlapMs=1 }
        ranked={ $copy.LoadEvidence.Matches[0].File='other.obj' }
        offset={ $copy.LoadEvidence.Matches[0].OffsetMs++ }
        cleanup={ $copy.LoadEvidence.CleanupVerified=$false }
        counts={ $copy.LoadEvidence.Helper.MatchedScans=0 }
        extra={ $copy.LoadReplay.Matches[0]|Add-Member NoteProperty Debug 'private' }
    }
    foreach ($case in $edits.Keys) {
        $copy=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($joined.JsonReport))
        . $edits[$case]
        $badPath=Join-Path $dir 'changed.json'
        [IO.File]::WriteAllText($badPath,(ConvertTo-Json -InputObject $copy -Depth 20 -Compress))
        $stopped=$false
        try { $null=Read-DefenderReport $badPath }
        catch { $stopped=$_.Exception.Message -like '*Invalid workload replay*' }
        Confirm-Workload $stopped "reject $case"
    }
    # Rebuild from the explicitly supplied originals. A file hash can be
    # pinned separately. Never consult the paths embedded in a report.
    $sourceArgs=@{AuditPath=$first.JsonReport;ReplayPath=$secondFile.JsonReport;ReportPath=$joined.JsonReport}
    $beforeCount=[IO.Directory]::GetFiles($dir).Count
    $digest=(Get-FileHash -LiteralPath $joined.JsonReport).Hash
    $confirmation=Test-MsDefenderTrace @sourceArgs -ExpectedSha256 $digest
    Confirm-Workload ($confirmation.Verified -and $confirmation.DigestPinned -and -not $confirmation.RecordingChecked -and
        $confirmation.InventoryChecked -and $confirmation.RankedMatches -eq 1 -and $confirmation.ReplayMatches -eq 3 -and
        $confirmation.ReplayRows -eq 8 -and $confirmation.Fields -gt 100) 'rebuild every field from both originals'
    Confirm-Workload ([IO.Directory]::GetFiles($dir).Count -eq $beforeCount -and
        (ConvertTo-Json $confirmation) -notmatch 'Demo|\.obj|[A-F0-9]{64}|defender-workload') 'no writes or path disclosure'
    function Reject-Original([string]$Case,$Options) {
        $stopped=$false
        try { Test-MsDefenderTrace @Options | Out-Null }
        catch { $stopped=$_.Exception.Message -like '*Trace verification*' }
        Confirm-Workload $stopped "reject original $Case"
    }
    Reject-Original 'pin mismatch' ($sourceArgs+@{ExpectedSha256='0'*64})
    $fake=Join-Path $dir 'untouched.etl'
    [IO.File]::WriteAllText($fake,'fixture for byte identity only')
    Reject-Original 'wrong recording' ($sourceArgs+@{RecordingPath=$fake})
    $copy=[IO.File]::ReadAllText($joined.JsonReport)
    $probe=Join-Path $dir 'probe.json'
    $alternate=$sourceArgs.Clone()
    $alternate.ReportPath=$probe
    [IO.File]::WriteAllText($probe,([environment]::NewLine+$copy+'  '))
    $fresh=Test-MsDefenderTrace @alternate
    Confirm-Workload ($fresh.Verified -and -not $fresh.DigestPinned) 'insignificant whitespace has no effect on comparison'
    $edits=[ordered]@{
        host=$copy.Replace('"Example"','"Somewhere else"')
        extra=$copy.Replace('"Example"','"Example", "Hidden": "extra"')
        duplicate=$copy.Replace('"Example"','"Other", "ComputerName": "Example"')
        valueCase=$copy.Replace('"Example"','"example"')
        keyCase=$copy.Replace('"Children"','"children"')
        changedKey=$copy.Replace('"CustomScan"','"Unknown"')
        digits=[regex]::Replace($copy,'"Children"\s*:\s*2\b','"Children":2.00000000000000001')
    }
    foreach ($case in $edits.Keys) {
        [IO.File]::WriteAllText($probe,$edits[$case])
        Reject-Original $case $alternate
    }
    $lower=$sourceArgs.Clone()
    $lower.AuditPath=$probe
    [IO.File]::WriteAllText($probe,([IO.File]::ReadAllText($first.JsonReport)+' '))
    Reject-Original 'different input bytes' $lower
    $lower.AuditPath='env:\not-an-audit.json'
    Reject-Original 'other provider' $lower
    $lower.AuditPath=Join-Path $dir 'absent-source.json'
    Reject-Original 'missing file' $lower
    $byHash=(Get-FileHash -LiteralPath $fake).Hash
    $fixture=$sourceArgs.Clone()
    foreach ($key in 'AuditPath','ReplayPath') {
        $fixture[$key]=Join-Path $dir "$key.json"
        [IO.File]::WriteAllText($fixture[$key],([IO.File]::ReadAllText($sourceArgs[$key]) -replace ('(?i)'+('a'*64)),$byHash))
    }
    $fixture.ReportPath=(Join-MsDefenderTrace -AuditPath $fixture.AuditPath -ReplayPath $fixture.ReplayPath -OutputPath $dir).JsonReport
    $checked=Test-MsDefenderTrace @fixture -RecordingPath $fake
    Confirm-Workload ($checked.Verified -and $checked.RecordingChecked -and $checked.InventoryChecked) 'check explicit recording bytes without interpreting the file'
    [IO.File]::AppendAllText($fake,'x')
    Reject-Original 'recording changed' ($fixture+@{RecordingPath=$fake})
    # Windows PowerShell sometimes emits 17 significant digits when a
    # later runtime writes fewer. Accept the other spelling only if those
    # exact source bytes support it at the same location.
    $short='{"Counters":[1.4],"ScanProfile":{"Values":[1.4]}}'
    $wide='{"ScanProfile":{"Values":[1.3999999999999999]},"Counters":[1.3999999999999999]}'
    $wideAudit='{"Counters":[1.3999999999999999]}'
    $wideReplay='{"ScanProfile":{"Values":[1.3999999999999999]}}'
    $checked=[DefenderEvidence.TraceVerification]::Check($short,$wide,$wideAudit,$wideReplay)
    Confirm-Workload ($checked.Fields -eq 3 -and $checked.SourceNumbers -eq 2) 'use exact floating tokens from the matching source'
    foreach ($case in 'outsideSource','otherOrdinal','otherValue','precision','derived') {
        $test=$wide
        $original=$wideAudit
        $projected=$short
        switch ($case) {
            outsideSource { $original=$short }
            otherOrdinal { $original='{"Counters":[1.4,1.3999999999999999]}' }
            otherValue { $original=$original.Replace('1.3999999999999999','1.41'); $test=$original; $projected='{"Counters":[1.4]}' }
            precision { $test='{"Counters":[9007199254740993]}'; $original=$test; $projected='{"Counters":[9007199254740992]}' }
            derived { $test='{"TraceLink":{"Value":1.3999999999999999}}'; $original=$test; $projected='{"TraceLink":{"Value":1.4}}' }
        }
        $caught=$false
        try { $null=[DefenderEvidence.TraceVerification]::Check($projected,$test,$original,$wideReplay) }
        catch { $caught=$true }
        Confirm-Workload $caught "reject source token mismatch $case"
    }
    $projected='{"LoadReplay":{"Matches":[{"Rank":2,"DurationMs":1.4}]}}'
    $saved=$projected.Replace('1.4','1.3999999999999999')
    $rows='{"ScanProfile":{"Rows":[{"DurationMs":1.4},{"DurationMs":1.3999999999999999}]}}'
    $checked=[DefenderEvidence.TraceVerification]::Check($projected,$saved,'{}',$rows)
    Confirm-Workload ($checked.SourceNumbers -eq 1) 'duration spelling from the exact source rank'
    $caught=$false
    try { $null=[DefenderEvidence.TraceVerification]::Check($projected.Replace(':2',':1'),$saved.Replace(':2',':1'),'{}',$rows) }
    catch { $caught=$true }
    Confirm-Workload $caught 'another replay rank cannot explain a numerical difference'
    $caught=$false
    try { $null=[DefenderEvidence.TraceVerification]::Check('{"Value":1.0E-06}','{"Value":1.0e-06}','{}','{}') }
    catch { $caught=$true }
    Confirm-Workload $caught 'numeric exponent casing without a matching source'
    # A same-folder file that was never generated is invisible to a
    # projection-only reader. At join time we have the original inventory.
    foreach ($case in 'outsideList','hiddenRank','missingMember','unknownCount') {
        $copy=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($first.JsonReport))
        $initial=$copy.LoadEvidence
        if ($case -eq 'outsideList') {
            $copy.TopScanContexts[0].TargetPath="$folder\app\absent.obj"
            $initial.Matches[0].File='absent.obj'
        } elseif ($case -eq 'unknownCount') {
            $copy.WorkloadInventory.Version='1'
        } else {
            if ($case -eq 'missingMember') { $copy.TopScanContexts[0].TargetPath=$private }
            $initial.Matches=@()
            $initial.MatchedCount=0
            $initial.Verdict='Inconclusive'
            $copy.ReportMetadata.AttributionStatus=$initial.Verdict
            $initial.Rejected.OtherTarget=1
            $initial.Helper.MatchedScans=0
        }
        $forged=Join-Path $dir 'forged.json'
        [IO.File]::WriteAllText($forged,(ConvertTo-Json -InputObject $copy -Depth 20 -Compress))
        $stopped=$false
        try { Join-MsDefenderTrace -AuditPath $forged -ReplayPath $secondFile.JsonReport -OutputPath $dir | Out-Null }
        catch { $stopped=$_.Exception.Message -like '*workload*' }
        Confirm-Workload $stopped "inventory rejects $case"
    }
    $audit.WorkloadInventory.PathHashes[0]='C'*64
    $bad=Save-DefenderReport $audit $dir 'mismatch'
    $mismatch=$false
    try { Join-MsDefenderTrace -AuditPath $bad.JsonReport -ReplayPath $secondFile.JsonReport -OutputPath $dir | Out-Null }
    catch { $mismatch=$_.Exception.Message -like '*inventory*' }
    Confirm-Workload $mismatch 'changed inventory'
    $audit.PSObject.Properties.Remove('WorkloadInventory')
    $oldFile=Save-DefenderReport $audit $dir 'old'
    $oldJoin=Read-DefenderReport (Join-MsDefenderTrace -AuditPath $oldFile.JsonReport -ReplayPath $secondFile.JsonReport -OutputPath $dir).JsonReport
    Confirm-Workload ($null -eq (Get-Prop $oldJoin LoadReplay)) 'no retroactive attribution without a manifest'
    Write-Host "[PASS] $($checks.Count) generator inventory, helper identity and deeper replay checks."
} $OutputRoot
