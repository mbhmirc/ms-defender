#Requires -Version 5.1
# Synthetic scan pairs and fake local source bytes. No live sessions here.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('scan-batch-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-Batch([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Scan batch failed for $Case"}
    $script:checks++
}
function Reject-Batch([scriptblock]$Run,[string]$Token) {
    $why=$false
    try {& $Run|Out-Null} catch {$why=$_.Exception.Message -like "*$Token*"}
    Confirm-Batch $why "refuse $Token"
}
& $module { Initialize-DefenderJsonReader;Initialize-ScanReader }
$base=([datetime]::new(2025,2,1,0,0,0,[DateTimeKind]::Utc)).ToFileTimeUtc()
function New-BatchPairs([string]$FileName,[int]$InputId,[bool]$Map=$true,[int]$Size=2) {
    $volumes=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($Map) { $volumes.Add('\Device\HarddiskVolume2','D:') }
    $a=[DefenderEvidence.ScanBatchCollector]::new($volumes)
    $sink=$a.Observer()
    $sink.Invoke('\Device\HarddiskVolume2\src\alpha.cs','C:\bin\worker.exe',$base,30000000)
    $sink.Invoke('D:\src\alpha.cs','D:\other\worker.exe',$base+10000000,40000000)
    $sink.Invoke('\Device\HarddiskVolume20\src\alpha.cs','C:\C.exe',$base+30000000,5000000)
    $sink.Invoke('\Device\HarddiskVolume2\src\beta.dll','c:\bin\WORKER.exe',$base+50000000,10000000)
    $sink.Invoke('\Device\HarddiskVolume2\src\beta.dll','C:\bin\worker.exe',$base+60000000,0)
    $sink.Invoke('','',$base+70000000,1000000)
    $sink.Invoke('=foo;"bad".js','@row',$base+71000000,5000000)
    $record=[DefenderEvidence.BatchRecording]@{
        InputIndex=$InputId;FileName=$FileName;Sha256=('A'*64);Bytes=64L
        Starts=7L;Stops=7L;Pairs=7;Records=22L
    }
    $a.Complete($record,$Size)
}
$sample=New-BatchPairs 'lab.etl' 1
$row=$sample.Recording
Confirm-Batch ($row.Pairs -eq 7 -and $row.Ticks -ceq '91000000' -and $row.State -ceq 'Read') 'complete time'
Confirm-Batch ($row.Peak -eq 2 -and $row.SpanTicks -ceq '76000000' -and $row.BusyTicks -ceq '66000000' -and $row.OverlapTicks -ceq '25000000') 'peak, activity, overlap and gap'
Confirm-Batch ($row.P50Ticks -ceq '5000000' -and $row.P95Ticks -ceq '40000000') 'nearest rank quantiles'
Confirm-Batch ($row.FirstFileTime -ceq [string]$base -and $row.LastFileTime -ceq [string]($base+76000000)) 'clock bounds'
Confirm-Batch ($sample.Groups.Count -eq 6 -and $sample.Rankings.Count -eq 12) 'all group dimensions'
function First-Rank($Result,[string]$Kind) {
    $t=@($Result.Rankings|Where-Object {$_.Dimension -eq $Kind -and $_.Rank -eq 1})
    Confirm-Batch ($t.Count -eq 1) "one leader for $Kind"
    return $t[0]
}
$p=First-Rank $sample 'Process'
Confirm-Batch ($p.Key -ceq 'worker.exe' -and $p.Count -eq 3 -and $p.Ticks -ceq '70000000') 'case-sensitive process leaf aggregation'
$p=First-Rank $sample 'Executable'
Confirm-Batch ($p.Key -ceq 'D:\other\worker.exe' -and $p.Count -eq 1 -and $p.Ticks -ceq '40000000') 'full process identity'
$f=First-Rank $sample 'File'
Confirm-Batch ($f.Key -ceq 'D:\src\alpha.cs' -and $f.Count -eq 2 -and $f.Ticks -ceq '70000000') 'mapped device path'
$f=First-Rank $sample 'NativeFile'
Confirm-Batch ($f.Key -ceq 'D:\src\alpha.cs' -and $f.Count -eq 1 -and $f.Ticks -ceq '40000000') 'independent recorded identity'
$p=First-Rank $sample 'Extension'
Confirm-Batch ($p.Key -ceq '.cs' -and $p.Count -eq 3 -and $p.Ticks -ceq '75000000') 'extension totals'
$p=First-Rank $sample 'Folder'
Confirm-Batch ($p.Key -ceq 'D:\src' -and $p.Count -eq 4 -and $p.Ticks -ceq '80000000') 'prefix boundary'
$group=$sample.Groups|Where-Object Dimension -eq 'Process'
Confirm-Batch ($group.Keys -eq 4 -and $group.Missing -eq 1 -and $group.MissingTicks -ceq '1000000' -and $group.OtherCount -eq 2 -and $group.OtherTicks -ceq '10000000') 'others and empty identifiers'
$plain=New-BatchPairs 'lab.etl' 1 $false
$f=First-Rank $plain File
Confirm-Batch ($f.Ticks -ceq '40000000' -and $plain.Recording.Mapped -eq 0 -and $row.Mapped -eq 3) 'preserve unmodified device paths by default'
$summary=[DefenderEvidence.ScanBatchCollector]::new($null)
$sink=$summary.Observer()
foreach ($v in 'z','a','y') { $sink.Invoke($v,$v,$base,100L) }
$rec=[DefenderEvidence.BatchRecording]@{InputIndex=1;Starts=3L;Stops=3L;Pairs=3;Records=6L;Sha256='F'*64;Bytes=33L;FileName='ties.etl'}
$ties=$summary.Complete($rec,2)
$p=First-Rank $ties Process
Confirm-Batch ($p.Key -ceq 'z' -and $p.Ordinal -eq 1 -and $p.MaxTicks -ceq '100') 'ties keep first completion order'
Confirm-Batch ($ties.Recording.Peak -eq 3 -and $ties.Recording.OverlapTicks -ceq '100') 'concurrent requests'
$set=New-BatchPairs '=demo;one.etl' 1 $false
$other=New-BatchPairs 'third.etl' 3 $false
$cases=@($set,$null,$other)
$files=@(foreach ($label in '=demo;one.etl','broken.etl','third.etl','zero.etl') {
    $file=Join-Path $dir $label
    [IO.File]::WriteAllText($file,'Shared synthetic bytes')
    $file
})
$result=& $module {
    param($List,$Samples,$Destination)
    function Test-ScanBatchPlatform { $true }
    function Invoke-ScanBatchReplays($Items) { }
    function Read-ScanBatchSource($Work,$Top) {
        $Record=$Work.Record
        if ($Record.InputIndex -eq 2) {throw 'private-string'}
        if ($Record.InputIndex -eq 4) {
            $empty=[DefenderEvidence.ScanBatchCollector]::new($null)
            $Record.Records=12L
            $Record.OrphanStops=1L
            $Record.Stops=1L
            return $empty.Complete($Record,$Top)
        }
        $view=$Samples[$Record.InputIndex-1]
        $view.Recording.Bytes=$Record.Bytes
        $view.Recording.Sha256=$Record.Sha256
        return $view
    }
    Export-MsDefenderScanBatch -Path $List -OutputPath $Destination -Top 2 -IncludeRoundedCsv
} $files $cases $dir
$light=Join-Path $dir 'no-dashboard'
$short=& $module {
    param($List,$Samples,$Destination)
    function Test-ScanBatchPlatform { $true }
    function Invoke-ScanBatchReplays($Items) { }
    function Read-ScanBatchSource($Work,$Top) {
        $Record=$Work.Record
        $Samples[0]
    }
    function Save-DefenderReport { throw 'Unexpected report write.' }
    Export-MsDefenderScanBatch -Path $List[0] -OutputPath $Destination -Top 2 -CsvOnly -IncludeRoundedCsv
} $files $cases $light
Confirm-Batch ($null -eq $short.JsonReport -and $null -eq $short.HtmlReport -and @(Get-ChildItem -LiteralPath $light -File).Count -eq 2) 'CSV-only writes exactly two requested files'
Confirm-Batch ($short.SummarySha256 -ceq (Get-FileHash -LiteralPath $short.SummaryCsv).Hash -and
    $short.RoundedSha256 -ceq (Get-FileHash -LiteralPath $short.RoundedCsv).Hash) 'CSV-only result digests'
Confirm-Batch (((Get-Content -LiteralPath $result.SummaryCsv -TotalCount 2) -join '|') -ceq
    ((Get-Content -LiteralPath $short.SummaryCsv) -join '|')) 'CSV-only includes complete first row'
Confirm-Batch (((Get-Content -LiteralPath $result.RoundedCsv -TotalCount 2) -join '|') -ceq
    ((Get-Content -LiteralPath $short.RoundedCsv) -join '|')) 'CSV-only includes rounded row'
Reject-Batch {Export-MsDefenderScanBatch -Path $files -CsvOnly -OutputPath '\\example.invalid\evidence'} 'local'
if ($env:OS -eq 'Windows_NT') {
    Reject-Batch {Export-MsDefenderScanBatch -Path $files -CsvOnly -OutputPath $PSScriptRoot} 'blocked'
}
$large=Join-Path $dir 'large.etl'
$stream=[IO.File]::Open($large,'CreateNew','Write','None')
try { $stream.SetLength(16MB+1) } finally { $stream.Dispose() }
$plan=@($files[0],$files[0],$files[0],$files[0],$large,$files[0],$large,$files[2],$files[2])
foreach ($stride in 1,2,3,4) {
    $counts=[Collections.Generic.List[int]]::new()
    $res=& $module {
        param($Paths,$Directory,$Chunk,$Sizes)
        function Test-ScanBatchPlatform { $true }
        function Invoke-ScanBatchReplays($Items) {
            $Sizes.Add($Items.Count)
            foreach ($part in $Items) {
                if ($part.Record.Bytes -gt 16MB -and $Items.Count -ne 1) {throw 'Expected isolated large input'}
                $denied=$false
                try { $other=[IO.File]::Open($part.File.FullName,'Open','Write','ReadWrite');$other.Dispose() }
                catch { $denied=$true }
                if ($env:OS -eq 'Windows_NT' -and -not $denied) { throw 'Input not locked' }
            }
        }
        function Read-ScanBatchSource($Work,$Top) {
            $Record=$Work.Record
            $empty=[DefenderEvidence.ScanBatchCollector]::new($null)
            $empty.Complete($Record,$Top)
        }
        Export-MsDefenderScanBatch -Path $Paths -OutputPath $Directory -CsvOnly -MaxReaders $Chunk
    } $plan $light $stride $counts
    $expected=@('','1,1,1,1,1,1,1,1,1','2,2,1,1,1,2','3,1,1,1,1,2','4,1,1,1,2')[$stride]
    Confirm-Batch (($counts -join ',') -ceq $expected) "bounded groups $stride"
    $order=@(Import-Csv -LiteralPath $res.SummaryCsv -Delimiter ';')
    Confirm-Batch (($order.InputIndex -join ',') -ceq '1,2,3,4,5,6,7,8,9' -and
        $order[4].FileName -ceq 'large.etl' -and $order[7].FileName -ceq 'third.etl') "stable order $stride"
    Confirm-Batch (@($order|Where-Object State -ne 'No pairs').Count -eq 0) "per-source status $stride"
}
Reject-Batch {Export-MsDefenderScanBatch -Path $files -MaxReaders 5 -OutputPath $dir} 'MaxReaders'
$text=[IO.File]::ReadAllText($result.JsonReport)
if ($env:OS -eq 'Windows_NT') {
    # Exercise the inner write guard with a private stand-in for the checkout.
    $blockedFolder=[IO.Directory]::CreateDirectory((Join-Path $dir 'simulated-checkout')).FullName
    $blockedFile=Join-Path $blockedFolder 'test.csv'
    Reject-Batch {
        & $module {
            param($Folder,$Csv,$Report)
            $prior=$script:RepositoryRoot
            try {
                $script:RepositoryRoot=$Folder
                Save-ScanBatchCsv $Report $Csv
            } finally { $script:RepositoryRoot=$prior }
        } $blockedFolder $blockedFile ([DefenderEvidence.ScanBatchReport]::Validate($text))
    } 'blocked'
    Confirm-Batch (@(Get-ChildItem -LiteralPath $blockedFolder -File -Force).Count -eq 0) 'no staged CSV in blocked folder'
}
$firstHash=(Get-FileHash -LiteralPath $result.SummaryCsv).Hash
$exists=$false
try {
    & $module { param($Csv,$Report) Save-ScanBatchCsv $Report $Csv } $result.SummaryCsv ([DefenderEvidence.ScanBatchReport]::Validate($text))
} catch {$exists=$true}
Confirm-Batch ($exists -and (Get-FileHash -LiteralPath $result.SummaryCsv).Hash -ceq $firstHash -and
    @(Get-ChildItem -LiteralPath $dir -File -Filter '*.part' -Force).Count -eq 0) 'no overwrite or leftover temporary file'
$r=($text|ConvertFrom-Json).ScanBatch
Confirm-Batch ($r.Recordings.Count -eq 4 -and $r.Groups.Count -eq 18 -and $r.Rankings.Count -eq 24) 'all input outcomes'
Confirm-Batch ($r.Top -eq 2 -and -not $r.LocalDrives) 'capture settings'
Confirm-Batch ($r.Recordings[1].State -ceq 'Unreadable' -and $r.Recordings[3].State -ceq 'No pairs') 'empty result distinct from failed read'
Confirm-Batch ($null -eq $r.Recordings[1].Ticks -and $r.Recordings[3].Ticks -ceq '0' -and $null -eq $r.Recordings[3].P95Ticks) 'retain unknowns'
Confirm-Batch ($r.Recordings[2].Sha256 -ceq (Get-FileHash -LiteralPath $files[2]).Hash) 'hash read input'
# Saved text escapes backslashes, so look for the unique folder name.
Confirm-Batch ($text.IndexOf([IO.Path]::GetFileName($dir),[StringComparison]::OrdinalIgnoreCase) -lt 0 -and $text -notmatch 'private-string') 'omit containing path and exception payload'
$csv=@(Import-Csv -LiteralPath $result.SummaryCsv -Delimiter ';')
Confirm-Batch ($csv.Count -eq 4 -and $csv[0].FileName -ceq "'=demo;one.etl") 'formula-safe filename and quote separator'
Confirm-Batch ($csv[0].MatchedEvents -eq '7' -and $csv[0].TopProcess -ceq 'worker.exe' -and $csv[0].TopProcessSeconds -ceq '7.0000000') 'summary columns'
Confirm-Batch ($csv[0].TotalScannedSeconds -ceq '9.1000000' -and $csv[0].TopFileSeconds -ceq '4.0000000') 'exact seconds'
Confirm-Batch ($csv[0].TopFile -ceq 'D:\src\alpha.cs' -and $csv[0].TopNativeFile -ceq $csv[0].TopFile) 'original and display paths'
Confirm-Batch ($csv[1].State -ceq 'Unreadable' -and -not $csv[1].MatchedEvents -and -not $csv[1].TopProcessSeconds) 'failed input has no duration'
Confirm-Batch ($csv[3].MatchedEvents -ceq '0' -and $csv[3].TotalScannedSeconds -ceq '0.0000000' -and -not $csv[3].TopFile) 'no invented leader'
Confirm-Batch ($csv[3].OrphanStops -ceq '1' -and $csv[3].Pending -ceq '0' -and $csv[3].Stops -ceq '1' -and -not $csv[1].Pending) 'CSV retains pairing counters'
$round=@(Import-Csv -LiteralPath $result.RoundedCsv -Delimiter ';')
Confirm-Batch ($round.Count -eq 4 -and $round[0].TopFileSeconds -eq '4.00' -and $round[0].TotalScannedSeconds -ceq '9.10') 'two decimal export'
Confirm-Batch (($round[0].PSObject.Properties.Name -join ',') -ceq 'FileName,TotalScannedSeconds,MatchedEvents,TopProcess,TopProcessSeconds,TopFile,TopFileSeconds') 'seven shared columns'
Confirm-Batch ($result.SummarySha256 -ceq (Get-FileHash -LiteralPath $result.SummaryCsv).Hash) 'CSV digest'
Reject-Batch {Export-MsDefenderScanBatch -Path 'https://example.invalid/x.etl' -OutputPath $dir} 'local'
Reject-Batch {Export-MsDefenderScanBatch -Path $result.SummaryCsv -OutputPath $dir} 'ETL'
Reject-Batch {Export-MsDefenderScanBatch -Path $files -OutputPath '\\example.invalid\evidence'} 'local'
if ($env:OS -eq 'Windows_NT') {
    Reject-Batch {Export-MsDefenderScanBatch -Path $files -OutputPath $PSScriptRoot} 'blocked'
}
Copy-Item -LiteralPath $result.JsonReport -Destination (Join-Path $OutputRoot 'scan-batch.json') -Force
Copy-Item -LiteralPath $result.HtmlReport -Destination (Join-Path $OutputRoot 'scan-batch.html') -Force
function Refuse-Batch([string]$Body,[string]$Case) {
    if ($text -ceq $Body) { throw "Batch test failed to change $Case" }
    $bad=Join-Path $dir 'invalid.json'
    $dest=Join-Path $dir 'invalid.xlsx'
    [IO.File]::WriteAllText($bad,$Body)
    $blocked=$false
    try {Export-MsDefenderWorkbook -ReportPath $bad -OutputPath $dest|Out-Null}
    catch { $blocked=$_.Exception.Message -like '*Invalid scan batch*' -or $_.Exception.Message -like '*Invalid Defender*' }
    Confirm-Batch ($blocked -and -not [IO.File]::Exists($dest)) "block $Case"
}
Refuse-Batch $text.Replace('"Ticks":"91000000"','"Ticks":"91000001"') 'modified totals'
Refuse-Batch $text.Replace('"Ticks":"91000000"','"Ticks":91000000') 'numeric rather than decimal tick string'
Refuse-Batch $text.Replace('"MaxTicks":"40000000"','"MaxTicks":"40000001"') 'leader beyond total'
Refuse-Batch $text.Replace('"OtherTicks":"10000000"','"OtherTicks":"0"') 'incorrect omitted time'
Refuse-Batch $text.Replace('"Peak":2','"Peak":3') 'impossible three-way overlap'
Refuse-Batch $text.Replace('"P95Ticks":"40000000"','"P95Ticks":"39000000"') '95th percentile below the maximum of seven'
Refuse-Batch $text.Replace('"P50Ticks":"5000000"','"P50Ticks":"40000000"') 'inflated median'
Refuse-Batch $text.Replace('"Starts":7','"Starts":8') 'unaccounted start'
Refuse-Batch $text.Replace('"Stops":7','"Stops":8') 'unaccounted stop'
Refuse-Batch $text.Replace('"AmbiguousStops":0','"AmbiguousStops":1') 'ambiguous without duplicate'
$badChar=[DefenderEvidence.ScanBatchCollector]::new($null)
$badChar.Observer().Invoke(('D:\folder\item'+[char]127+'.cs'),'worker.exe',$base,100L)
Confirm-Batch ($badChar.InvalidData -and -not $badChar.LimitReached) 'invalid path is not a capacity limit'
Reject-Batch {$badChar.Complete($rec,2)} 'distribution'
Refuse-Batch $text.Replace('"Peak":2','"Peak":1') 'overlap at peak one'
Refuse-Batch $text.Replace('"OverlapTicks":"25000000"','"OverlapTicks":"25000001"') 'inconsistent overlap'
Refuse-Batch $text.Replace('"SpanTicks":"76000000"','"SpanTicks":"76000001"') 'incorrect span'
Refuse-Batch $text.Replace('"Dimension":"Folder"','"Dimension":"File"') 'repeated grouping'
Refuse-Batch $text.Replace('"InputIndex":1','"InputIndex":3') 'duplicate source'
Refuse-Batch $text.Replace('"Key":"worker.exe"','"Key":"unrelated.exe"') 'partial executable lower bound'
$keptText=$text
$wide=New-BatchPairs 'lab.etl' 1 $false 20
$all=[pscustomobject]@{
    ReportMetadata=[pscustomobject]@{Kind='ScanBatch';SchemaVersion=3;ComputerName='Lab';GeneratedAt='2026-01-01 10:00:00'}
    PerformanceImpactTable=@()
    ScanBatch=[pscustomobject]@{
        Top=20;LocalDrives=$false;Recordings=@($wide.Recording);Groups=$wide.Groups;Rankings=$wide.Rankings
    }
}
$text=ConvertTo-Json -InputObject $all -Depth 15 -Compress
$complete=[DefenderEvidence.ScanBatchReport]::Validate($text)
Confirm-Batch ($complete.Groups.Count -eq 6) 'complete projections are accepted'
Refuse-Batch $text.Replace('"Key":"worker.exe"','"Key":"unrelated.exe"') 'wrong process name'
Refuse-Batch $text.Replace('"Key":"D:\\src"','"Key":"D:\\other"') 'wrong parent folder'
Refuse-Batch $text.Replace('"Key":".cs"','"Key":".html"') 'wrong extension'
[IO.File]::WriteAllText((Join-Path $OutputRoot 'scan-batch-all.json'),$text)
$mapped=New-BatchPairs 'mapped.etl' 1 $true 20
$all.ScanBatch=[pscustomobject]@{
    Top=20;LocalDrives=$true;Recordings=@($mapped.Recording);Groups=$mapped.Groups;Rankings=$mapped.Rankings
    Volumes=@([pscustomobject]@{InputIndex=1;Device='\Device\HarddiskVolume2';Drive='D:';Count=3})
}
$text=ConvertTo-Json -InputObject $all -Depth 15 -Compress
$complete=[DefenderEvidence.ScanBatchReport]::Validate($text)
Confirm-Batch ($complete.Volumes.Count -eq 1 -and $complete.Volumes[0].Count -eq 3) 'complete drive translation evidence'
Confirm-Batch ($mapped.Volumes.Count -eq 1 -and $mapped.Volumes[0].Device -ceq '\Device\HarddiskVolume2' -and
    $mapped.Volumes[0].Drive -ceq 'D:' -and $mapped.Volumes[0].Count -eq 3) 'retain only active drive counts'
Refuse-Batch $text.Replace('"Key":"\\Device\\HarddiskVolume2\\src\\alpha.cs"','"Key":"C:\\other\\beta.dll"') 'impossible mapping from a DOS drive'
Refuse-Batch $text.Replace('"Key":"\\Device\\HarddiskVolume2\\src\\alpha.cs"','"Key":"\\Device\\HarddiskVolume2\\src\\beta.cs"') 'changed mapped suffix'
Refuse-Batch $text.Replace('"Drive":"D:"','"Drive":"F:"') 'wrong mapped drive'
Refuse-Batch $text.Replace('"Device":"\\Device\\HarddiskVolume2"','"Device":"\\Device\\HarddiskVolume20"') 'wrong mapped volume'
Refuse-Batch $text.Replace('"Device":"\\Device\\HarddiskVolume2"','"Device":"\\Device\\FakeMup"') 'ineligible volume'
Refuse-Batch $text.Replace('"Mapped":3','"Mapped":2') 'wrong mapped requests'
Refuse-Batch $text.Replace('"LocalDrives":true','"LocalDrives":false') 'mapping without permission'
Refuse-Batch $text.Replace('"Volumes":','"volumes":') 'volume alias'
$mappedFile=Join-Path $OutputRoot 'scan-batch-mapped.json'
[IO.File]::WriteAllText($mappedFile,$text)
$mappedBook=Export-MsDefenderWorkbook -ReportPath $mappedFile -OutputPath (Join-Path $dir 'mapped.xlsx')
Confirm-Batch ($mappedBook.Length -gt 0) 'open mapped volume workbook'
# The top native label already uses D:. Only the omitted native row
# contributes a mapped request. Its destination still has to fit.
$map=[Collections.Generic.Dictionary[string,string]]::new()
$map.Add('\Device\HarddiskVolume2','D:')
$small=[DefenderEvidence.ScanBatchCollector]::new($map)
$observer=$small.Observer()
$observer.Invoke('D:\src\alpha.cs','one.exe',$base,30L)
$observer.Invoke('\Device\HarddiskVolume2\src\alpha.cs','one.exe',$base+50,10L)
$record=[DefenderEvidence.BatchRecording]@{
    InputIndex=1;FileName='partial.etl';Sha256=('C'*64);Bytes=64L
    Starts=2L;Stops=2L;Pairs=2;Records=4L
}
$smallSource=$small.Complete($record,1)
$all.ScanBatch=[pscustomobject]@{
    Top=1;LocalDrives=$true;Recordings=@($smallSource.Recording);Groups=$smallSource.Groups
    Rankings=$smallSource.Rankings;Volumes=$smallSource.Volumes
}
$text=ConvertTo-Json -InputObject $all -Depth 15 -Compress
$complete=[DefenderEvidence.ScanBatchReport]::Validate($text)
Confirm-Batch ($complete.Volumes[0].Count -eq 1) 'omitted source maps to retained file'
[IO.File]::WriteAllText((Join-Path $OutputRoot 'scan-batch-tail.json'),$text)
Refuse-Batch $text.Replace('"Drive":"D:"','"Drive":"E:"') 'omitted source cannot land on a different drive'
Refuse-Batch $text.Replace('"Mapped":1','"Mapped":0').Replace(('"Volumes":'+(ConvertTo-Json -InputObject $smallSource.Volumes -Compress)),'"Volumes":[]') 'undocumented mapping'
foreach($variation in 'folder','root','reserved') {
    $map=[Collections.Generic.Dictionary[string,string]]::new()
    $map.Add('\Device\HarddiskVolume2','D:')
    $map.Add('\Device\HarddiskVolume1','C:')
    $small=[DefenderEvidence.ScanBatchCollector]::new($map)
    $observer=$small.Observer()
    if ($variation -eq 'reserved') {
        $observer.Invoke('D:\a','one.exe',$base,30L)
        $observer.Invoke('C:\b','one.exe',$base+50,29L)
        $observer.Invoke('\Device\HarddiskVolume1\b','one.exe',$base+100,20L)
        $observer.Invoke('\Device\HarddiskVolume2\a','one.exe',$base+150,5L)
        $n=4
    } else {
        $parent=if ($variation -eq 'folder') { '\src\' } else { '\' }
        $observer.Invoke(('D:'+$parent+'alpha.cs'),'one.exe',$base,30L)
        $observer.Invoke(('\Device\HarddiskVolume2'+$parent+'beta.cs'),'one.exe',$base+50,10L)
        $n=2
    }
    $record=[DefenderEvidence.BatchRecording]@{
        InputIndex=1;FileName='partial.etl';Sha256=('C'*64);Bytes=64L
        Starts=$n;Stops=$n;Pairs=$n;Records=2*$n
    }
    $smallSource=$small.Complete($record,1)
    $all.ScanBatch=[pscustomobject]@{
        Top=1;LocalDrives=$true;Recordings=@($smallSource.Recording);Groups=$smallSource.Groups
        Rankings=$smallSource.Rankings;Volumes=$smallSource.Volumes
    }
    $text=ConvertTo-Json -InputObject $all -Depth 15 -Compress
    $complete=[DefenderEvidence.ScanBatchReport]::Validate($text)
    Confirm-Batch ($complete.Volumes.Count -ge 1) "valid $variation drive evidence"
    [IO.File]::WriteAllText((Join-Path $OutputRoot "scan-batch-$variation.json"),$text)
    Refuse-Batch $text.Replace('"Drive":"D:"','"Drive":"E:"') "wrong drive against $variation evidence"
}
$text=$keptText
Refuse-Batch $text.Replace('"Rank":1','"Rank":2') 'rank gaps'
Refuse-Batch $text.Replace('"Mapped":0','"Mapped":1') 'unexpected drive mappings'
Refuse-Batch $text.Replace('"State":"No pairs"','"State":"Unreadable"') 'false failure'
Refuse-Batch $text.Replace('"OrphanStops":1','"OrphanStops":2') 'orphan count exceeds stops'
Refuse-Batch $text.Replace('"State":"Read"','"State":"No pairs"') 'pairs on empty recording'
Refuse-Batch $text.Replace('"SchemaVersion":3','"schemaVersion":3') 'metadata alias'
Refuse-Batch $text.Replace('"ScanBatch":','"scanBatch":') 'section alias'
Refuse-Batch $text.Replace('"Records":22','"Records":2') 'impossible raw count'
Refuse-Batch $text.Replace('"Top":2','"Top":2,"Top":2') 'repeated field'
Reject-Batch {Export-MsDefenderWorkbook -ReportPath $result.JsonReport -OutputPath (Join-Path $dir 'redacted.xlsx') -Redact} 'restricted data'
$book=Export-MsDefenderWorkbook -ReportPath $result.JsonReport -OutputPath (Join-Path $dir 'batch.xlsx')
Confirm-Batch ($book.Length -gt 0) 'open workbook'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
    try {$names=$reader.ReadToEnd()} finally { $reader.Dispose() }
    foreach ($name in 'ScanBatchScope','ScanRecordings','ScanGroupCoverage','ScanRanking') {
        Confirm-Batch ($names.Contains('name="'+$name+'"')) "sheet $name"
    }
} finally { $archive.Dispose() }
Write-Host "[PASS] $checks scan batch checks."
