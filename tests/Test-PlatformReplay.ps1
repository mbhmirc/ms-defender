#Requires -Version 5.1
# Compile the constrained argument builder and feed synthetic platform
# replies into the module. Never launch the Windows platform in these tests.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('summary-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-Summary([bool]$Pass,[string]$Case) {
    if (!$Pass) {throw "Platform replay failed for $Case"}
    $script:checks++
}
function Reject-Summary([scriptblock]$Run,[string]$Token,[string]$Case) {
    $why=$false
    try {& $Run|Out-Null} catch {$why=$_.Exception.Message -like "*$Token*"}
    Confirm-Summary $why "refuse $Case"
}
if (!('DefenderProvider.SavedReader' -as [type])) {
    $refs=@{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $refs.ReferencedAssemblies=@('System','System.Core') }
    $source=Join-Path $PSScriptRoot '../analysis/PlatformReader.cs'
    # Stamp it like the module does, or a later import in this process stops.
    . (Join-Path $PSScriptRoot '../analysis/ReaderSource.ps1')
    Add-Type -TypeDefinition ([IO.File]::ReadAllText($source)+(Get-DefenderReaderStamp PlatformReader $source)) -ErrorAction Stop @refs
}
$reader=[DefenderProvider.SavedReader]
$builder=$reader.GetMethod('SummaryArguments',[Reflection.BindingFlags]'Static,NonPublic')
Confirm-Summary ($null -ne $builder -and $null -ne $reader.GetMethod('ReadSummary')) 'summary operation'
$example='C:\example\literal spaces [1].etl'
$line=$builder.Invoke($null,@($example,20,3,2000,0))
Confirm-Summary ($line -ceq '-PerformanceReport -RecordingPath "C:\example\literal spaces [1].etl" -TopScans 2000 -TopFiles 20 -TopProcesses 20 -TopExtensions 20 -TopPaths 20 -TopPathsDepth 1 -TopScansPerExtension 3 -Overview') 'single query with no filter'
$line=$builder.Invoke($null,@($example,1000,100,100000,900000))
Confirm-Summary ($line.EndsWith(' -TopScansPerExtension 100 -MinDuration 9000000000 -Overview')) 'maximum ticks without overflow'
foreach($bad in @(
    @(0,1,1,0),@(1001,1,1001,0),@(1,0,1,0),@(1,101,1,0),@(2,1,1,0),@(1,1,100001,0),@(1,1,1,-1),@(1,1,1,900001)
)) {
    Reject-Summary { $builder.Invoke($null,@($example)+$bad) } 'validate' 'invalid query sizes'
}
Confirm-Summary ((Get-Command Import-MsDefenderRecording).Parameters.ContainsKey('PlatformReader')) 'alternate replay switch'
$path=Join-Path $dir 'example.etl'
[IO.File]::WriteAllText($path,'Synthetic input')
$sourceHash=(Get-FileHash -LiteralPath $path).Hash
$open='{ScanType:"RealTimeScan",Reason:"File open",SkipReason:"Not skipped",Path:"C:\\source\\file.cs",ProcessPath:"C:\\bin\\app.exe",ProcessId:100,ThreadId:4294967295,StartTime:133828416000000001,EndTime:133828416000003001,Duration:3000,Extra:[{ScanType:"FileScan",Path:"C:\\src\\other.cs",StartTime:133828416000000011,EndTime:133828416000000101,Duration:90},{Message:"Read",Name:"C:\\log.txt",StartTime:133828416000000031,EndTime:133828416000000071,Duration:40,Debug:["clean","an error"]}]}'
$skipped='{ScanType:"ProcessScan",SkipReason:"Optimization",ScannedProcessId:552,ScannedProcessIdPath:"C:\\bin\\target.exe",ProcessId:-1,Image:"target.exe",ThreadId:0,StartTime:133828416000001501,EndTime:133828416000002500,Duration:999,Extra:[]}'
$other='{ScanType:"FileScan",SkipReason:"0",ProcessPath:"C:\\bin\\app.exe",Path:"C:\\src\\test.txt",ThreadId:55,StartTime:133828416000002999,EndTime:133828416000005001,Duration:2002,Extra:[]}'
$undetermined=$other.Replace('SkipReason:"0"','SkipReason:"Other"').Replace('2002,','2001,').Replace('000005001','000005000')
$stats='Count:1,TotalDuration:3000,AverageDuration:3000,MinDuration:3000,MaxDuration:3000,MedianDuration:3000'
$document='{Overview:{StartTime:133828416000000001,EndTime:133828416000100001,FileScans:2,FileScansDuration:4003,ProcessScans:1,ProcessScansDuration:999,RealTimeScans:1,OnDemandScans:0,RealTimeScansDuration:3000,OnDemandScansDuration:0,SkipScanCount:1,MaxScanDuration:3000,MedianScanDuration:2001,PerfHints:["Review repeats"]},TopScans:['+$open+','+$other+','+$undetermined+','+$skipped+'],TopFiles:[{Path:"C:\\source\\file.cs",'+$stats+'}],TopProcesses:[{Process:"C:\\bin\\app.exe",'+$stats+'}],TopExtensions:[{Extension:"cs",'+$stats+',Scans:['+$open+']}],TopPaths:[{Path:"C:\\source",'+$stats+'}]}'
$empty='{Overview:{StartTime:133828416000000001,EndTime:133828416000100001,RealTimeScans:0,OnDemandScans:0,FileScans:0,ProcessScans:0,SkipScanCount:0,PerfHints:[]},TopScans:[],TopFiles:[],TopProcesses:[],TopExtensions:[],TopPaths:[]}'
function Open-Example([string]$Document,[int]$Warnings=0,[int]$Top=2,[int]$Cap=20,[int]$Threshold=0,[string]$Folder=$dir) {
    & $module {
        param($Name,$Dest,$Document,$Warnings,$Top,$Cap,$Threshold)
        function Read-PlatformReplaySummary($Stream,$TopN,$Nested,$ScanLimit,$MinDurationMs) {
            if ($Stream.CanWrite -or $Stream.Name -ne $Name -or $TopN -ne $Top -or $Nested -ne 3 -or
                $ScanLimit -ne $Cap -or $MinDurationMs -ne $Threshold) {throw 'Bad platform request'}
            [pscustomobject]@{Version='4.18.10000.100';Hash=('A'*64);Documents=@($Document);Warnings=@($Warnings)}
        }
        function Get-MpPerformanceReport {throw 'Unrequested standard replay'}
        Import-MsDefenderRecording -Path $Name -OutputPath $Dest -SourceHost 'Fixture' -TopN $Top -Nested 3 -ScanLimit $Cap -MinDurationMs $Threshold -PlatformReader -WarningAction SilentlyContinue
    } $path $Folder $Document $Warnings $Top $Cap $Threshold
}
$r=Open-Example $document 2
$v=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($r.JsonReport))
Confirm-Summary ($v.SourceInfo.Format -ceq 'ETL' -and $v.SourceInfo.Sha256 -ceq $sourceHash -and $v.ReportMetadata.DuplicateStartWarnings -eq 2) 'input name and warning counts'
Confirm-Summary ($v.SourceInfo.Reader -ceq 'Platform' -and $v.SourceInfo.ReaderVersion -ceq '4.18.10000.100' -and $v.SourceInfo.ReaderSha256 -ceq ('A'*64)) 'reader version and digest'
Confirm-Summary ($v.TopScanContexts.Count -eq 2 -and $v.TopScanContexts[0].ProcessName -ceq 'app.exe (100)' -and
    $v.TopScanContexts[0].CommentSamples[0] -ceq 'FileScan C:\src\other.cs lasted 90' -and
    $v.TopScanContexts[0].CommentSamples[1] -ceq 'Expensive operation "Read" started at 133828416000000031 lasted 40' -and
    $v.TopScanContexts[0].CommentSamples[2] -ceq 'an error') 'preserve named operations and chronological detail'
Confirm-Summary ($v.ExtensionHotspots.Count -eq 1 -and $v.ExtensionHotspots[0].DominantFolderPath -ceq 'C:\source' -and
    $v.ExtensionHotspots[0].ObservedDurationMs -eq 0.3 -and $v.ExtensionHotspots[0].AttributionSource -eq 'Extension scans') 'nested extension scope'
Confirm-Summary ($v.PerformanceImpactTable.Count -eq 6 -and $v.PerformanceImpactTable[1].Item -ceq 'C:\bin\app.exe' -and
    $v.PerformanceImpactTable[0].MedianMs -eq 0.3) 'same ranked table'
$p=$v.ScanProfile
Confirm-Summary ($p.SourceRows -eq 4 -and $p.Measured -eq 2 -and $p.Timed -eq 2 -and $p.Unknown -eq 1 -and $p.Skipped -eq 1 -and
   $p.ReportedTotal -eq 4 -and $p.ReportedSkipped -eq 1 -and $p.Coverage -ceq 'All reported rows') 'full rows outside the rank limit'
Confirm-Summary ($p.StartRemainderTicks -eq 1 -and $p.SpanMs -eq 10 -and $p.Rows[1].OffsetMs -eq 0.2998 -and $p.TotalMs -eq 0.5002 -and
    $p.BusyMs -eq 0.5 -and $p.OverlapMs -eq 0.0002 -and $p.PeakParallel -eq 2 -and
    $p.P50Ms -eq 0.2002 -and $p.P95Ms -eq 0.3 -and $p.P99Ms -eq 0.3) 'union and overlap to a single tick'
Confirm-Summary ($p.Rows[0].Pid -eq 100 -and $p.Rows[0].ThreadId -eq 4294967295 -and $p.Rows[0].PidSource -ceq 'Caller' -and
    $p.Rows[0].CallerIdToken -ceq '100' -and $null -eq $p.Rows[1].Pid -and $p.Rows[1].PidSource -ceq 'Unavailable' -and
    $p.Rows[3].Pid -eq 552 -and $p.Rows[3].PidSource -ceq 'Target' -and $p.Rows[3].CallerIdToken -ceq '-1' -and $p.Rows[3].ScannedProcessId -eq 552) 'separate caller and target'
$zero=Open-Example $empty
$z=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($zero.JsonReport))).ScanProfile
Confirm-Summary ($z.SourceRows -eq 0 -and $null -eq $z.P95Ms -and $null -eq $z.BusyMs -and $z.Coverage -ceq 'All reported rows') 'zero request report'
$limited=Open-Example ($document.Replace('FileScans:2','FileScans:3'))
Confirm-Summary ((ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($limited.JsonReport))).ScanProfile.Coverage -ceq 'Partial') 'ranked sample'
$conflict=Open-Example ($document.Replace('SkipScanCount:1','SkipScanCount:0'))
Confirm-Summary ((ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($conflict.JsonReport))).ScanProfile.Coverage -ceq 'Count mismatch') 'overview conflict'
$filtered=Open-Example $empty 0 2 20 100
Confirm-Summary ((ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($filtered.JsonReport))).ScanProfile.Coverage -ceq 'Partial') 'filter not complete'
# A matching grand total can mask impossible per-family counts or costs.
function Check-Coverage([string]$Document,[string]$Label,[string]$Case) {
    $value=[DefenderEvidence.ScanBreakdown]::ReadReplaySummary($Document,2,3,20,0,0)
    Confirm-Summary ($value.ScanProfile.Coverage -ceq $Label) $Case
}
Check-Coverage ($document.Replace('FileScans:2','FileScans:1').Replace('ProcessScans:1','ProcessScans:2')) 'Count mismatch' 'swapped family counts'
Check-Coverage ($document.Replace('FileScansDuration:4003','FileScansDuration:0')) 'Count mismatch' 'time below observed file requests'
Check-Coverage ($document.Replace('FileScansDuration:4003','FileScansDuration:4004')) 'Count mismatch' 'time left with no missing file requests'
Check-Coverage ($document.Replace('FileScans:2','FileScans:3').Replace('FileScansDuration:4003','FileScansDuration:7004')) 'Count mismatch' 'unattainable remaining file duration'
Check-Coverage ($document.Replace('OnDemandScansDuration:0','OnDemandScansDuration:1')) 'Count mismatch' 'impossible unobserved family duration'
Check-Coverage ($document.Replace('ProcessScansDuration:999','ProcessScansDuration:998')) 'Count mismatch' 'skipped family has a reported duration'
Check-Coverage ($document.Replace('FileScans:2','FileScans:3').Replace('FileScansDuration:4003','FileScansDuration:4100')) 'Partial' 'feasible partial family'
Check-Coverage ($document.Replace('FileScansDuration:4003,','')) 'Partial' 'missing duration for a populated family'
Check-Coverage ($document.Replace('ScanType:"FileScan"','ScanType:"OtherScan"')) 'Partial' 'unclassified family'
Check-Coverage ($document.Replace('OnDemandScansDuration:0,','')) 'All reported rows' 'missing duration for zero-count family'
$index=0
foreach ($bad in @(
    'missing',($document+'{}'),$document.Replace('TopFiles:', 'TopScans:[],TopFiles:'),
    $document.Replace('SkipScanCount:1','SkipScanCount:1,skipscancount:1'),
    $document.Replace('TopScans:', 'ExtraScanList:'),$document.Replace('ThreadId:55','ThreadId:-1'),
    $document.Replace('ThreadId:55','ThreadId:4294967296'),$document.Replace('ProcessId:100','ProcessId:-2'),
    $document.Replace('Duration:2002','Duration:2001'),$document.Replace('Duration:2002','Duration:2002.0'),
    $document.Replace('StartTime:133828416000002999','StartTime:133828416000005002'),
    $document.Replace('EndTime:133828416000100001','EndTime:133828416000000000'),
    $document.Replace('Extra:[]','Extra:[true]'),$document.Replace('Count:1,TotalDuration','Count:0,TotalDuration'),
    $document.Replace('MedianDuration:3000','MedianDuration:4000'),
    $document.Replace('TotalDuration:3000','TotalDuration:0'),$document.Replace('Process:"','ProcessX:"'),
    $document.Replace('TopExtensions:[','TopExtensions:[true,')
)) {
    $index++
    if ($bad -ceq $document){throw "Unchanged fixture $index"}
    Reject-Summary {Open-Example $bad} 'platform' "malformed response $index"
}
Reject-Summary {Open-Example $empty 1} 'platform' 'no scans with warnings'
Reject-Summary {Open-Example $document -1} 'platform' 'negative warnings'
Reject-Summary {Open-Example $document 0 2 3} 'platform' 'too many scans'
Reject-Summary {Open-Example $document 0 4 2} 'ScanLimit' 'scope'
if ($env:OS -eq 'Windows_NT') {
    Reject-Summary {Open-Example $document 0 2 20 0 $PSScriptRoot} 'blocked' 'unsafe output'
}
$xlsx=[IO.Path]::ChangeExtension($r.JsonReport,'.xlsx')
$null=Export-MsDefenderWorkbook -ReportPath $r.JsonReport -OutputPath $xlsx
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package=[IO.Compression.ZipFile]::OpenRead($xlsx)
try {
    $stream=[IO.StreamReader]::new($package.GetEntry('xl/workbook.xml').Open())
    try { $indexText=$stream.ReadToEnd() } finally { $stream.Dispose() }
    Confirm-Summary ($indexText.Contains('ReplaySource') -and $indexText.Contains('ScanRecords')) 'workbook identity sheets'
    $parts=@(foreach($entry in $package.Entries) {
        if (!$entry.FullName.StartsWith('xl/worksheets/')) {continue}
        $stream=[IO.StreamReader]::new($entry.Open())
        try {$stream.ReadToEnd()} finally { $stream.Dispose() }
    })
    $content=$parts -join ''
    foreach($expected in 'ReaderSha256','ThreadId','PidSource','ScannedProcessId','CallerIdToken','4.18.10000.100','4294967295','552','-1') {
        Confirm-Summary ($content.Contains('>'+$expected+'<')) "exported $expected"
    }
} finally {$package.Dispose()}
# Same numeric ID seen as both a caller and a target. Never append
# the target's ID to an unrelated image, or collapse the two groups.
$distinct=$document.Replace('ProcessId:100','ProcessId:552').Replace('ProcessId:-1,Image:"target.exe"','ProcessId:-1,ProcessPath:"C:\\bin\\caller.exe"').Replace('SkipReason:"Optimization"','SkipReason:"None"').Replace('SkipScanCount:1','SkipScanCount:0')
$evidence=Open-Example $distinct 5 4
$separate=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($evidence.JsonReport))
Confirm-Summary ($separate.TopScanContexts[0].ProcessName -ceq 'app.exe (552)' -and
    $separate.TopScanContexts[3].ProcessPath -ceq 'C:\bin\caller.exe' -and !$separate.TopScanContexts[3].ProcessName -and
    $separate.ScanProfile.Rows[3].PidSource -ceq 'Target') 'never pair a missing caller with the target ID'
$audit=Join-Path $dir 'source-audit.json'
$sample=[ordered]@{
    ReportMetadata=[ordered]@{SchemaVersion=3;Kind='Audit';ComputerName='Fixture';TopN=1;MinDurationMs=30;DuplicateStartWarnings=3
        RecordingSha256=$sourceHash;RecordingStartUnixMs=$p.StartUnixMs;RecordDuration=1;GeneratedAt='2025-01-31 13:15:16'}
    SourceInfo=[ordered]@{Name='original-audit';Format='Synthetic'}
    PerformanceImpactTable=@();TopScanContexts=@();ExtensionHotspots=@();ResourceSamples=@()
}
[IO.File]::WriteAllText($audit,(ConvertTo-Json -InputObject $sample -Depth 10))
$joined=Join-MsDefenderTrace -AuditPath $audit -ReplayPath $evidence.JsonReport -OutputPath $dir
$j=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($joined.JsonReport))
Confirm-Summary ($j.SourceInfo.Name -ceq 'original-audit' -and $j.TraceLink.ReplaySource.Reader -ceq 'Platform' -and
    $j.TraceLink.ReplaySource.ReaderSha256 -ceq ('A'*64) -and $j.TraceLink.ReplaySource.Sha256 -ceq $sourceHash -and
    $j.TraceLink.ReplayTopN -eq 4 -and $j.ReportMetadata.ReplayDuplicateStartWarnings -eq 5) 'retain original and replay sources'
# The sole generated match is the second request. Neither filtering nor
# export may renumber it as the first request in the recording.
$generatedLeaf='DefenderWorkload_'+('2'*32)
$generatedPath="D:\Demo\$generatedLeaf\app\two.obj"
$generatedDocument=$document.Replace('C:\\src\\test.txt',$generatedPath.Replace('\','\\'))
$generatedReplay=Open-Example $generatedDocument 0 4
$generatedSource=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($generatedReplay.JsonReport))
$generatedAudit=Join-Path $dir 'workload-audit.json'
& $module {
    param($Leaf,$Target,$Replay,$Digest,$Output)
    $from=[long]$Replay.ScanProfile.StartUnixMs
    $receipt=[pscustomobject]@{Mode='PowerShell';Leaf=$Leaf;Files=@($Target);StartMs=$from;EndMs=$from+4
        Children=1;Bytes=4;NativeHelper=$false;CleanupVerified=$true}
    $list=New-DefenderWorkloadInventory $receipt
    $ranked=@($Replay.TopScanContexts[1])
    $proof=Get-LoadEvidence $receipt $ranked $from 1 -Inventory $list
    $auditInput=[ordered]@{
        ReportMetadata=[ordered]@{SchemaVersion=3;Kind='Audit';ComputerName='Fixture';TopN=1;MinDurationMs=0;SyntheticWorkload=$true
            RecordingSha256=$Digest;RecordingStartUnixMs=$from;RecordDuration=1;GeneratedAt='2025-01-31 13:15:16'}
        TopScanContexts=$ranked;PerformanceImpactTable=$Replay.PerformanceImpactTable;ResourceSamples=@()
        LoadEvidence=$proof;WorkloadInventory=$list
    }
    [IO.File]::WriteAllText($Output,(ConvertTo-Json -InputObject $auditInput -Depth 14))
} $generatedLeaf $generatedPath $generatedSource $sourceHash $generatedAudit
$generatedLink=Join-MsDefenderTrace -AuditPath $generatedAudit -ReplayPath $generatedReplay.JsonReport -OutputPath $dir
$proof=Test-MsDefenderTrace -AuditPath $generatedAudit -ReplayPath $generatedReplay.JsonReport -ReportPath $generatedLink.JsonReport -RequireInventory
Confirm-Summary ($proof.Verified -and $proof.InventoryChecked -and $proof.ReplayMatches -eq 1) 'verify platform replay against the original audit and path inventory'
$paired=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($generatedLink.JsonReport))
Confirm-Summary ($paired.LoadReplay.MatchedCount -eq 1 -and $paired.LoadReplay.Matches[0].Rank -eq 2 -and
    $paired.LoadEvidence.Matches[0].Rank -eq 1) 'independent audit and replay ordinals'
Copy-Item -LiteralPath $generatedLink.JsonReport -Destination (Join-Path $OutputRoot 'platform-generated.json') -Force
Copy-Item -LiteralPath $generatedLink.HtmlReport -Destination (Join-Path $OutputRoot 'platform-generated.html') -Force
$joinedBook=[IO.Path]::ChangeExtension($joined.JsonReport,'.xlsx')
$null=Export-MsDefenderWorkbook -ReportPath $joined.JsonReport -OutputPath $joinedBook
$book=[IO.Compression.ZipFile]::OpenRead($joinedBook)
try {
    $stream=[IO.StreamReader]::new($book.GetEntry('xl/workbook.xml').Open())
    try {Confirm-Summary ($stream.ReadToEnd().Contains('LinkedReplaySource')) 'include linked reader in workbook'} finally {$stream.Dispose()}
} finally {$book.Dispose()}
$joinedView=Join-Path $dir 'joined-redacted.html'
$null=Export-MsDefenderDashboard -ReportPath $joined.JsonReport -OutputPath $joinedView -Redact
$joinedMasked=[IO.File]::ReadAllText($joinedView)
Confirm-Summary (!$joinedMasked.Contains('4.18.10000.100') -and !$joinedMasked.Contains('example.etl') -and !$joinedMasked.Contains($sourceHash)) 'redacted join omits both source identities'
$noRows=Open-Example ($empty.Replace('RealTimeScans:0','RealTimeScans:9')) 0 2 20 100
# Older links require evidence of a match at every audited rank and at
# least three distinct starts. Include one rounded duration from a legacy run.
$later=$other.Replace('000002999','000012999').Replace('000005001','000015001')
$latest=$undetermined.Replace('000002999','000022999').Replace('000005000','000025000')
$past=Open-Example ($document.Replace($other,$later).Replace($undetermined,$latest)) 0 4
$baseline=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($past.JsonReport))
$pastAudit=Join-Path $dir 'legacy-audit.json'
$sample.ReportMetadata.Remove('RecordingSha256')
$sample.ReportMetadata.RecordingFile='C:\synthetic\example.etl'
$sample.ReportMetadata.MinDurationMs=0
$sample.ReportMetadata.TopN=3
$sample.TopScanContexts=@($baseline.TopScanContexts[0..2])
$sample.TopScanContexts[2].DurationMs=0.2
[IO.File]::WriteAllText($pastAudit,(ConvertTo-Json -InputObject $sample -Depth 20))
$legacy=Join-MsDefenderTrace -AuditPath $pastAudit -ReplayPath $past.JsonReport -OutputPath $dir -MatchLegacyScans
$admitted=& $module { param($file) Read-DefenderReport $file } $legacy.JsonReport
Confirm-Summary ($admitted.TraceLink.Method -ceq 'Ranked scan match' -and $admitted.TraceLink.MatchedRanks -eq 3) 'round-tripped legacy match'
# A request can begin before the end of a fractional trace and still
# round down to the next whole millisecond relative to the floored origin.
$lateFile=$undetermined.Replace('000002999','000093001').Replace('000005000','000095002')
$edgeText=[regex]::Replace($document.Replace($undetermined,$lateFile),'133828416[0-9]{9}',{
    param($value) ([long]$value.Value+8999L).ToString([cultureinfo]::InvariantCulture)
})
$edgeReplay=Open-Example $edgeText 0 4
$edge=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($edgeReplay.JsonReport))
Confirm-Summary ($edge.ScanProfile.StartRemainderTicks -eq 9000 -and $edge.ScanProfile.Rows[2].OffsetMs -eq 9.3 -and
    $edge.TopScanContexts[2].StartUnixMs-$edge.ScanProfile.StartUnixMs -eq 10) 'fractional end fixture'
$sample.TopScanContexts=@($edge.TopScanContexts[0..2])
$edgeAudit=Join-Path $dir 'last-partial-ms.json'
[IO.File]::WriteAllText($edgeAudit,(ConvertTo-Json -InputObject $sample -Depth 20))
$edgeJoined=Join-MsDefenderTrace -AuditPath $edgeAudit -ReplayPath $edgeReplay.JsonReport -OutputPath $dir -MatchLegacyScans
$ending=& $module { param($file) Read-DefenderReport $file } $edgeJoined.JsonReport
Confirm-Summary ($ending.TraceLink.MatchedRanks -eq 3) 'last partial millisecond on both readers'
$noSkip=Open-Example ($document.Replace('SkipReason:"Not skipped",',''))
$unstated=& $module {param($file) Read-DefenderReport $file} $noSkip.JsonReport
Confirm-Summary ($unstated.TopScanContexts[0].ScanState -ceq 'Unspecified' -and $unstated.ScanProfile.Rows[0].State -ceq 'Unknown') 'retain implicit skip state in the context'
$carry=$document.Replace('000000001,EndTime:133828416000003001','000010000,EndTime:133828416000013000').Replace('000000011','000010011').Replace('000000101','000010101').Replace('000000031','000010031').Replace('000000071','000010071')
$fraction=Open-Example $carry
$carried=& $module {param($file) Read-DefenderReport $file} $fraction.JsonReport
Confirm-Summary ($carried.TopScanContexts[0].StartUnixMs -eq $carried.ScanProfile.StartUnixMs+1 -and $carried.ScanProfile.Rows[0].OffsetMs -eq 0.9999) 'carry a single FILETIME tick across a millisecond'
$corrupt=Join-Path $dir 'changed.json'
function Reject-Edit([string]$Report,[scriptblock]$Edit,[string]$Case) {
    $changed=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Report))
    & $Edit $changed
    [IO.File]::WriteAllText($corrupt,(ConvertTo-Json -InputObject $changed -Compress -Depth 20))
    Reject-Summary { & $module { param($file) Read-DefenderReport $file } $corrupt } 'platform replay' $Case
}
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[3].PidSource='Caller'} 'caller supplied by a target'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[3].ScannedProcessId=91} 'different target ID'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[0].CallerIdToken='0100'} 'malformed token'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[0].CallerIdToken=100} 'non-string token'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[1].ThreadId=-1} 'negative thread'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[1].ThreadId=4294967296} 'oversized thread'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[1].PidSource='Target'} 'no target ID'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[3].OffsetMs=10.0001} 'untimed status outside trace'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[0].OffsetMs=9.7001} 'last tick outside trace'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[0].DurationMs=0.30001} 'fractional tick'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.StartRemainderTicks=2} 'changed start fraction'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Rows[3].State='Measured'} 'mislabeled skipped scan'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.BusyMs=0.49} 'changed union'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.P95Ms=0.2} 'changed percentile'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.ReportedSkipped=2} 'changed skipped count'
Reject-Edit $r.JsonReport {param($c) $c.ScanProfile.Untimed=1} 'changed timed count'
Reject-Edit $r.JsonReport {param($c) $c.SourceInfo.Overview.FileScansDuration=0} 'saved family inconsistency'
Reject-Edit $r.JsonReport {param($c) $c.SourceInfo.Overview.FileScans=1;$c.SourceInfo.Overview.ProcessScans=2} 'saved swapped counts'
Reject-Edit $r.JsonReport {param($c) $c.SourceInfo.ReaderVersion='v1'} 'bad version'
Reject-Edit $r.JsonReport {param($c) $c.SourceInfo.ReaderSha256='G'*64} 'nonhex reader digest'
Reject-Edit $r.JsonReport {param($c) $c.SourceInfo.Reader='Legacy'} 'unsupported reader'
Reject-Edit $r.JsonReport {param($c) $c.SourceInfo=$null} 'removed direct source'
Reject-Edit $r.JsonReport {param($c) $c.ReportMetadata.MinDurationMs=1} 'threshold excludes displayed scans'
Reject-Edit $r.JsonReport {param($c) $c.ReportMetadata.DuplicateStartWarnings=-1} 'stored warning count'
Reject-Edit $r.JsonReport {param($c) $c.TopScanContexts[0].ProcessName='app.exe (552)'} 'context PID contradicts the request'
Reject-Edit $evidence.JsonReport {param($c) $c.TopScanContexts[3].ProcessName='caller.exe (552)'} 'append target to caller after import'
Reject-Edit $noRows.JsonReport {param($c) $c.ScanProfile.Coverage='All reported rows'} 'claim filtered scans are complete'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.ReplaySource.Sha256='B'*64} 'changed linked digest'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.ReplaySource=$null} 'removed linked source'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.ReplayTopN=0} 'invalid linked scope'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.ReplayScanLimit=1} 'changed linked limit'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.TraceSpanMs=100} 'changed linked span'
Reject-Edit $joined.JsonReport {param($c) $c.ScanProfile.Rows[3].Pid=15} 'changed linked target'
Reject-Edit $r.JsonReport {param($c) $c.TopScanContexts[0].StartUnixMs+=1000} 'shifted context start'
Reject-Edit $r.JsonReport {param($c) $c.TopScanContexts[0].ScanState='Skipped'} 'shifted scan disposition'
Reject-Edit $r.JsonReport {param($c) $c.TopScanContexts[0].Reason='Different'} 'changed scan purpose'
Reject-Edit $r.JsonReport {param($c) $c.TopScanContexts[0].ProcessPath=$null} 'removed caller path'
Reject-Edit $r.JsonReport {param($c) $c.SourceInfo=$null;foreach($q in $c.ScanProfile.Rows){$q.PSObject.Properties.Remove('PidSource')}} 'partial provenance'
foreach($key in 'PidSource','ThreadId','CallerIdToken','ScannedProcessId') {
    Reject-Edit $r.JsonReport {
        param($c) $c.SourceInfo=$null
        foreach($q in $c.ScanProfile.Rows){foreach($n in 'PidSource','ThreadId','CallerIdToken','ScannedProcessId'){$q.PSObject.Properties.Remove($n)}}
        $c.ScanProfile.Rows[3] | Add-Member NoteProperty $key.ToLowerInvariant() 4
    } "partial platform alias $key on last row"
}
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.RequestedStartMs=25} 'different requested start'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.RequestedEndMs=2} 'different requested end'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.SamplesInTrace=3} 'inconsistent sample window'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.WorkloadStartMs=0} 'missing workload source'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.Method='Ranked scan match'} 'legacy link with recording digest'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.MatchedRanks=3} 'ranks claimed for digest join'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.AuditSha256='Z'*64} 'audit digest syntax'
Reject-Edit $joined.JsonReport {param($c) $c.TraceLink.ReplaySha256='0'*63} 'replay digest syntax'
Reject-Edit $legacy.JsonReport {param($c) $c.ReportMetadata | Add-Member NoteProperty RecordingSha256 ('A'*64)} 'conflicting audit digest in legacy join'
Reject-Edit $legacy.JsonReport {param($c) $c.TraceLink.MatchedRanks=2} 'too few legacy matches'
Reject-Edit $legacy.JsonReport {param($c) $c.ReportMetadata.RecordingFile='other.etl'} 'different legacy name'
Reject-Edit $legacy.JsonReport {param($c) $c.ReportMetadata.MinDurationMs=3} 'different legacy filter'
Reject-Edit $legacy.JsonReport {param($c) $c.TopScanContexts[1].StartUnixMs+=1} 'different legacy start'
Reject-Edit $legacy.JsonReport {param($c) $c.TopScanContexts[1].DurationMs=0.3} 'different legacy duration'
Reject-Edit $legacy.JsonReport {param($c) $c.TopScanContexts[1].ProcessPath='other.exe'} 'different legacy caller'
Reject-Edit $legacy.JsonReport {param($c) $c.TopScanContexts[1].TargetPath='other.cs'} 'different legacy file'
Reject-Edit $legacy.JsonReport {param($c) $c.TopScanContexts[1].SkipReason='Excluded'} 'different legacy disposition'
Reject-Edit $legacy.JsonReport {param($c) $c.ScanProfile.Rows[1].OffsetMs=0.2998;$c.TopScanContexts[1].StartUnixMs--} 'three matches without three distinct starts'
$duplicate=[IO.File]::ReadAllText($r.JsonReport).Replace('"PidSource":"Caller"','"Pid\u0053ource":"Target","PidSource":"Caller"')
Confirm-Summary ($duplicate.Contains('Pid\u0053ource')) 'duplicate key fixture'
[IO.File]::WriteAllText($corrupt,$duplicate)
Reject-Summary { & $module { param($file) Read-DefenderReport $file } $corrupt } 'platform replay' 'duplicate source'
foreach($case in @($zero,$noRows,$limited,$filtered,$conflict,$r,$joined)) {
    $confirmed=& $module { param($file) Read-DefenderReport $file } $case.JsonReport
    Confirm-Summary ($null -ne $confirmed.ScanProfile) 'consistent reloaded evidence'
}
$private=Join-Path $dir 'marked.html'
$null=Export-MsDefenderDashboard -ReportPath $r.JsonReport -OutputPath $private -Redact
$masked=[IO.File]::ReadAllText($private)
Confirm-Summary (!$masked.Contains($sourceHash) -and !$masked.Contains('4.18.10000.100') -and !$masked.Contains('example.etl') -and !$masked.Contains('C:\\source')) 'redaction omits platform context'
if ($env:OS -eq 'Windows_NT') {
    $previousRoot=$env:OneDrive
    try {
        $blocked=Join-Path $dir 'synthetic-sync'
        $env:OneDrive=$blocked
        foreach ($blocked in $env:OneDrive,(Join-Path $PSScriptRoot ('results/blocked-'+[guid]::NewGuid().ToString('N')))) {
            Reject-Summary {Export-MsDefenderDashboard -ReportPath $r.JsonReport -OutputPath (Join-Path $blocked 'test.html')} 'blocked' 'reopened dashboard stays local'
            Reject-Summary {Export-MsDefenderWorkbook -ReportPath $r.JsonReport -OutputPath (Join-Path $blocked 'test.xlsx')} 'blocked' 'workbook stays local'
            Reject-Summary {Join-MsDefenderTrace -AuditPath $audit -ReplayPath $evidence.JsonReport -OutputPath $blocked} 'blocked' 'joined output stays local'
            Reject-Summary {Export-MsDefenderDashboard -ReportPath $joined.JsonReport -OutputPath (Join-Path $blocked 'test.html')} 'blocked' 'joined dashboard stays local'
            Reject-Summary {Export-MsDefenderWorkbook -ReportPath $joined.JsonReport -OutputPath (Join-Path $blocked 'test.xlsx')} 'blocked' 'joined workbook stays local'
            $compare=Join-Path $PSScriptRoot '../defender-compare.ps1'
            Reject-Summary {& $compare -BaselineReport $r.JsonReport -CurrentReport $evidence.JsonReport -OutputPath $blocked -NoOpenReport} 'blocked' 'comparison JSON stays local'
            Confirm-Summary (![IO.Directory]::Exists($blocked)) 'comparison cannot leave a partial summary'
            Reject-Summary {Invoke-MsDefenderFleet -ReportPath $r.JsonReport,$joined.JsonReport -OutputPath $blocked -IncludeWorkbook} 'blocked' 'fleet manifest stays local'
            Confirm-Summary (![IO.Directory]::Exists($blocked)) 'fleet cannot leave a partial manifest'
            Reject-Summary {Invoke-MsDefenderFleet -ReportPath $r.JsonReport -OutputPath $blocked -Redact} 'blocked' 'masked fleet keeps destination policy'
            Reject-Summary {Export-MsDefenderDashboard -ReportPath $r.JsonReport -OutputPath (Join-Path $blocked 'masked.html') -Redact} 'blocked' 'masked dashboard keeps destination policy'
            Reject-Summary {Export-MsDefenderWorkbook -ReportPath $r.JsonReport -OutputPath (Join-Path $blocked 'masked.xlsx') -Redact} 'blocked' 'masked workbook keeps destination policy'
            Confirm-Summary (![IO.Directory]::Exists($blocked)) 'no sync folder created'
        }
    } finally { $env:OneDrive=$previousRoot }
}
$combined=Join-Path $dir 'local-comparison'
& (Join-Path $PSScriptRoot '../defender-compare.ps1') -BaselineReport $r.JsonReport -CurrentReport $evidence.JsonReport -OutputPath $combined -NoOpenReport *> $null
Confirm-Summary ([IO.Directory]::GetFiles($combined,'*.json').Length -eq 1 -and [IO.Directory]::GetFiles($combined,'*.html').Length -eq 1) 'local comparison produces both files'
$fleet=Invoke-MsDefenderFleet -ReportPath $r.JsonReport,$joined.JsonReport -OutputPath (Join-Path $dir 'local-fleet') -IncludeWorkbook
Confirm-Summary ($fleet.Received -eq 2 -and !$fleet.Failed -and [IO.File]::Exists($fleet.Manifest) -and [IO.File]::Exists($fleet.HtmlReport) -and [IO.File]::Exists($fleet.Workbook)) 'local fleet produces all files'
$null=[IO.Directory]::CreateDirectory($OutputRoot)
Copy-Item -LiteralPath $edgeJoined.JsonReport -Destination (Join-Path $OutputRoot 'platform-last-tick.json') -Force
Copy-Item -LiteralPath $legacy.JsonReport -Destination (Join-Path $OutputRoot 'platform-legacy.json') -Force
Copy-Item -LiteralPath $fraction.JsonReport -Destination (Join-Path $OutputRoot 'platform-carry.json') -Force
Copy-Item -LiteralPath $noSkip.JsonReport -Destination (Join-Path $OutputRoot 'platform-unspecified.json') -Force
Copy-Item -LiteralPath $joined.HtmlReport -Destination (Join-Path $OutputRoot 'platform-link.html') -Force
Copy-Item -LiteralPath $joined.JsonReport -Destination (Join-Path $OutputRoot 'platform-link.json') -Force
Copy-Item -LiteralPath $noRows.HtmlReport -Destination (Join-Path $OutputRoot 'platform-empty.html') -Force
Copy-Item -LiteralPath $r.HtmlReport -Destination (Join-Path $OutputRoot 'platform-replay.html') -Force
Copy-Item -LiteralPath $r.JsonReport -Destination (Join-Path $OutputRoot 'platform-replay.json') -Force
# The top-level performance table never reads child directories. Request
# only the root ranking when this provider exposes a depth switch.
$nativeCalls=[Collections.Generic.List[string]]::new()
& $module {
    param($Path,$Calls)
    function Get-MpPerformanceReport {param($TopPaths,$TopPathsDepth,$Overview)}
    function Get-DefenderNativeReport($Options) {
        if ($Options.TopPathsDepth -ne 1 -or $Options.TopPaths -ne 20 -or !$Options.Overview) {throw 'Expected shallow folder rankings'}
        $Calls.Add('Current '+$Options.Path)
        [pscustomobject]@{TopScans=@();DuplicateStartWarnings=0}
    }
    $null=Read-DefenderRecording (Get-Item -LiteralPath $Path) 'test' 30 20 20 0 3
    function Get-MpPerformanceReport {param($TopPaths)}
    function Get-DefenderNativeReport($Options) {
        if ($Options.ContainsKey('TopPathsDepth') -or $Options.TopPaths -ne 20 -or $Options.ContainsKey('Overview')) {throw 'Unknown parameter sent to legacy reader'}
        $Calls.Add('Legacy '+$Options.Path)
        [pscustomobject]@{TopScans=@();DuplicateStartWarnings=0}
    }
    $null=Read-DefenderRecording (Get-Item -LiteralPath $Path) 'test' 30 20 20 0 3
} $path $nativeCalls
$nativePath=(Get-Item -LiteralPath $path).FullName
Confirm-Summary (@($nativeCalls -ceq "Current $nativePath").Count -eq 1) 'one shallow query from the current native reader'
Confirm-Summary (@($nativeCalls -ceq "Legacy $nativePath").Count -eq 1 -and $nativeCalls.Count -eq 2) 'one query from the legacy native reader'
Write-Host "[PASS] $checks input and summary checks."
