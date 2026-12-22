#Requires -Version 5.1
# Synthetic English CLI output. Never start a collector or resolve a reported path.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ([guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Confirm-Linux([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Saved Linux activity failed for $Case"}
    $checks.Add($Case)
}
function Save-LinuxText([string]$Content,[string]$FileName,[string]$Format='MdatpEbpf',[string]$Extension='txt') {
    $file=Join-Path $dir ("private-cli.$Extension")
    [IO.File]::WriteAllText($file,$Content)
    $out=Import-MsDefenderPerformanceReport -Path $file -Format $Format -OutputPath $dir -TopN 2 -SourceHost 'sample-device'
    $data=Get-Content -Raw -Encoding UTF8 -LiteralPath $out.JsonReport|ConvertFrom-Json
    Confirm-Linux ($data.SourceInfo.Sha256 -ceq (Get-FileHash -LiteralPath $file).Hash) "hash $FileName"
    Confirm-Linux ($data.PerformanceImpactTable.Count -eq 0 -and $null -eq $data.PSObject.Properties['ExclusionSuggestions']) 'no synthetic timings or recommendations'
    Copy-Item -LiteralPath $out.JsonReport -Destination (Join-Path $OutputRoot "$FileName.json") -Force
    Copy-Item -LiteralPath $out.HtmlReport -Destination (Join-Path $OutputRoot "$FileName.html") -Force
    $data.Mdatp
}
function Confirm-LinuxReject([string]$Content,[string]$Format='MdatpEbpf',[string]$Extension='txt') {
    $file=Join-Path $dir ("rejected.$Extension")
    [IO.File]::WriteAllText($file,$Content)
    $rejected=$false
    try { Import-MsDefenderPerformanceReport -Path $file -Format $Format -OutputPath $dir -TopN 2|Out-Null }
    catch { $rejected=$true }
    Confirm-Linux $rejected "rejected $Format input $($checks.Count)"
}
$ebpf=@'
Top initiator paths:
/private-work/data sync (deleted) : 500
/private-work/Data sync (deleted) : 100
/private-work/tools : 52 : 50
/private-work/data sync (deleted) : 350

Top syscall ids:
80 : 6000
221 : 250
0 : 1500
221 : 250
80 : 2000
'@
$e=Save-LinuxText $ebpf 'linux-ebpf'
Confirm-Linux ($e.Metric -ceq 'eBPF initiators' -and $e.Count -eq 1000 -and $e.SourceCount -eq 3 -and $e.RowCount -eq 4) 'distinct initiator counts'
Confirm-Linux ($e.Groups.Count -eq 2 -and $e.Groups[0].Source -ceq '/private-work/data sync (deleted)' -and $e.Groups[0].Count -eq 850 -and $e.Groups[0].SharePct -eq 85) 'case-sensitive paths and top N'
Confirm-Linux ($e.Rows[2].Source -ceq '/private-work/tools : 52' -and $e.Rows[2].Line -eq 4) 'last colon and source line'
Confirm-Linux ($e.SyscallCount -eq 10000 -and $e.SyscallIdCount -eq 3 -and $e.SyscallRowCount -eq 5) 'independent syscall totals'
Confirm-Linux ($e.SyscallGroups.Count -eq 2 -and $e.SyscallGroups[0].Id -eq 80 -and $e.SyscallGroups[0].Count -eq 8000 -and $e.SyscallGroups[0].SharePct -eq 80) 'distinct syscall denominator'
Confirm-Linux ($e.SyscallRows[2].Id -eq 0 -and $e.SyscallRows[2].Line -eq 10 -and $e.SyscallGroups[1].Id -eq 0) 'zero id and original row'
Confirm-Linux ($null -eq $e.DurationMs -and $null -eq $e.ReportedEvents -and $e.TimedRows -eq 0) 'no invented interval or grand total'
$hot=@'
Total Events: 1200 Time: 12s. Throughput: 77.3333 events/sec.
=========== Top 72 Hot Event Sources ===========
count         file path
850   /private-work/a text file
100   /private-work/B
50    /private-work/B
'@
$runLog="[INFO] Collecting Hot Event Sources"+[char]10+"[WARN] Fixture"+[char]10+$hot+[char]10+"[OK] Done"
$f=Save-LinuxText $runLog 'linux-files' MdatpHotFiles log
Confirm-Linux ($f.InputKind -ceq 'Hot text' -and $f.Metric -ceq 'File events' -and $f.Count -eq 1000 -and $f.ReportedEvents -eq 1200) 'direct hot file counts'
Confirm-Linux ($f.DeclaredSources -eq 72 -and $f.Rows.Count -eq 3 -and $f.Rows[0].Line -eq 6) 'wrapped text and partial source rows'
Confirm-Linux ($null -eq $f.Rows[1].Auth -and $null -eq $f.Rows[1].Notify -and $null -eq $f.Rows[1].PidCount) 'no invented JSON fields'
Confirm-Linux ($f.ReportedSeconds -eq 12 -and $f.ReportedRate -eq 77.3333 -and $f.ListedPct -eq 83.333333 -and $f.RemainingEvents -eq 200) 'do not recompute the displayed throughput'
$x=Save-LinuxText ($hot.Replace('file path','executable path').Replace('1200','1000')) 'linux-executables' MdatpHotExecutables
Confirm-Linux ($x.Metric -ceq 'Executable events' -and $x.ListedPct -eq 100 -and $x.Groups[1].Count -eq 150) 'whole executable list'
$noTotal=Save-LinuxText ($hot.Substring($hot.IndexOf('==='))) 'linux-unknown-total' MdatpHotFiles
Confirm-Linux ($null -eq $noTotal.ReportedEvents -and $null -eq $noTotal.ListedPct -and $null -eq $noTotal.ReportedRate) 'absent header is unknown'
$zero=Save-LinuxText ($ebpf -replace ' : \d+(?=\r?\n|\z)',' : 0') 'linux-zero'
Confirm-Linux ($zero.SyscallCount -eq 0 -and $null -eq $zero.SyscallGroups[0].SharePct -and $null -eq $zero.Groups[0].SharePct) 'zero counts do not supply a denominator'
$hotJson='{"totalEvent":"1200","eventSource":[{"path":"/private-work/B","authCount":"5","notifyCount":"3","pidCount":"2"}]}'
$j=Save-LinuxText $hotJson 'linux-structured' MdatpHotFiles json
Confirm-Linux ($j.InputKind -ceq 'Hot JSON' -and $j.RemainingEvents -eq 1192 -and $j.ListedPct -eq 0.666667) 'total and listed JSON'
foreach ($invalid in $ebpf.Replace('500','-5'),$ebpf.Replace('500','5.2'),$ebpf.Replace('500','9007199254740991'),
    $ebpf.Replace('80 : 6000','80 : 9007199254740991'),$ebpf.Replace('221 : 250','4294967296 : 1'),
    $ebpf.Replace('80 : 6000','file : 6000'),$ebpf.Replace('Top initiator paths:',''),$ebpf.Replace('Top syscall ids:',''),
    $ebpf.Replace('/private-work/tools','relative'),$ebpf.Replace('Top syscall ids:','Top initiator paths:'),
    $ebpf.Substring(0,$ebpf.IndexOf('80 :')),($ebpf+[char]10+'trailing data'),
    ('[ERROR] Failed'+[char]10+$ebpf),($ebpf+[char]10+'[INFO] End'+[char]10+'90 : 10'),
    $ebpf.Replace(' (deleted)',' '+[char]0),($ebpf+[char]10+$ebpf),$hot) {
    Confirm-LinuxReject $invalid
}
foreach ($invalid in $hot.Replace('1200','0'),$hot.Replace('1200','900'),$hot.Replace('Top 72','Top 1'),
    $hot.Replace('850','9007199254740992'),$hot.Replace('77.3333','NaN'),$hot.Replace('file path','executable path'),
    $hot.Replace('a text file','a'+[char]9+'file'),$hot.Replace('100   /','100.0   /'),$hot.Replace('12s.','12ms.'),
    $hot.Replace('Top 72','Top -2'),$hot.Replace('850','-1'),($hot+[char]10+'[ERROR] Unknown'),$ebpf) {
    Confirm-LinuxReject $invalid MdatpHotFiles
}
Confirm-LinuxReject $hot MdatpHotExecutables
Confirm-LinuxReject $hotJson MdatpEbpf json
Confirm-LinuxReject ($hotJson.Replace('1200','7')) MdatpHotFiles json
if ($env:OS -eq 'Windows_NT') {
    # Use a private synthetic directory as a blocked root in this process only.
    $prev=$env:OneDrive
    $blockedPath=Join-Path $dir 'simulated-sync'
    $source=Join-Path $dir 'input.txt'
    [IO.File]::WriteAllText($source,$ebpf)
    $blocked=$false
    try {
        $env:OneDrive=$blockedPath
        try { Import-MsDefenderPerformanceReport -Path $source -Format MdatpEbpf -OutputPath (Join-Path $blockedPath 'reports')|Out-Null }
        catch { $blocked=$true }
    } finally { $env:OneDrive=$prev }
    Confirm-Linux ($blocked -and -not [IO.Directory]::Exists($blockedPath)) 'blocked output before any creation'
}
$encodingSource=Join-Path $dir 'marked.txt'
$unicodeName='/input/'+[char]0x4e88+[char]0x00e9
$sample="Top initiator paths:"+[char]10+$unicodeName+" : 3"+[char]10+"Top syscall ids:"+[char]10+"0 : 7"+[char]10
foreach ($enc in [Text.UTF8Encoding]::new($true,$true),[Text.UnicodeEncoding]::new($false,$true,$true),
    [Text.UnicodeEncoding]::new($true,$true,$true),[Text.UTF32Encoding]::new($false,$true,$true),[Text.UTF32Encoding]::new($true,$true,$true)) {
    [IO.File]::WriteAllText($encodingSource,$sample,$enc)
    $out=Import-MsDefenderPerformanceReport -Path $encodingSource -Format MdatpEbpf -OutputPath $dir
    $decoded=Get-Content -LiteralPath $out.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
    Confirm-Linux ($decoded.Mdatp.Rows[0].Source -ceq $unicodeName) "strict Unicode $($enc.CodePage)"
    $prefix=$enc.GetPreamble()+$enc.GetBytes('Top initiator paths:'+[char]10+'/input/')
    $suffix=$enc.GetBytes(' : 3'+[char]10+'Top syscall ids:'+[char]10+'0 : 7')
    [byte[]]$badBytes=switch($enc.CodePage) {
        65001 {255}
        1200  {0;216}
        1201  {216;0}
        12000 {0;0;17;0}
        12001 {0;17;0;0}
    }
    foreach ($broken in @(($prefix+$badBytes+$suffix),($enc.GetPreamble()+$enc.GetBytes($sample)+[byte]240))) {
        [IO.File]::WriteAllBytes($encodingSource,[byte[]]$broken)
        $blocked=$false
        try {Import-MsDefenderPerformanceReport -Path $encodingSource -Format MdatpEbpf -OutputPath $dir|Out-Null} catch { $blocked=$true }
        Confirm-Linux $blocked "strict malformed bytes $($enc.CodePage)"
    }
}
function Confirm-LinuxSaved($Value,[bool]$Expected,[string]$Case) {
    $ok=$true
    $src=$Value|ConvertTo-Json -Depth 15 -Compress
    try { & (Get-Module MSDefender) {param($src) ConvertFrom-DefenderReportJson $src 'saved'} $src|Out-Null }
    catch { if ($_.Exception.Message -like '*Invalid mdatp*') {$ok=$false} else { throw } }
    Confirm-Linux ($ok -eq $Expected) $Case
}
$record=Get-Content -LiteralPath (Join-Path $OutputRoot 'linux-ebpf.json') -Raw -Encoding UTF8|ConvertFrom-Json
$list=$record.Mdatp.SyscallRows
$record.Mdatp.PSObject.Properties.Remove('SyscallRows')
$record.Mdatp|Add-Member NoteProperty syscallRows $list
Confirm-LinuxSaved $record $false 'mis-cased syscall table'
$record=Get-Content -LiteralPath (Join-Path $OutputRoot 'linux-structured.json') -Raw -Encoding UTF8|ConvertFrom-Json
$record.Mdatp.Rows[0].Source='/a|/b'
$record.Mdatp.Groups[0].Source='/b'
$record.Mdatp.Groups[0].Identity='Path|/a'
Confirm-LinuxSaved $record $false 'separator cannot hide mismatched identity'
$record.Mdatp.Groups[0].Identity='Path'
$record.Mdatp.Groups[0].Source='/a|/b'
Confirm-LinuxSaved $record $true 'pipe character in Unix path'
$record.SourceInfo.Format='MdatpHotExecutables'
Confirm-LinuxSaved $record $false 'mismatched format'
$record.SourceInfo.Format='mDatPHOTfiLES'
Confirm-LinuxSaved $record $true 'case-insensitive parameter value'
$record.SourceInfo.File='other.txt'
Confirm-LinuxSaved $record $false 'mismatched text source'
$record.SourceInfo.File='original.json'
$record.SourceInfo.Sha256='invalid'
Confirm-LinuxSaved $record $false 'malformed digest'
$record.SourceInfo.Sha256='5'*64
foreach ($key in 'InputKind','RemainingEvents','ListedPct') { $record.Mdatp.PSObject.Properties.Remove($key) }
$record.Mdatp.Rows[0].PSObject.Properties.Remove('Line')
Confirm-LinuxSaved $record $true 'legacy hot source export'
$record.Mdatp.Count=1000
Confirm-LinuxSaved $record $false 'legacy hot source totals'
$record=Get-Content -LiteralPath (Join-Path $OutputRoot 'linux-structured.json') -Raw -Encoding UTF8|ConvertFrom-Json
$record.SourceInfo.Format='MdatpStatistics'
$record.Mdatp.Metric='Real-time scans'
$record.Mdatp.ReportedEvents=$null
$record.Mdatp.Rows[0].Name='App'
$record.Mdatp.Rows[0].Pid=14
$record.Mdatp.Rows[0].Auth=$record.Mdatp.Rows[0].Notify=$record.Mdatp.Rows[0].PidCount=$null
foreach ($key in 'InputKind','RemainingEvents','ListedPct') { $record.Mdatp.PSObject.Properties.Remove($key) }
$record.Mdatp.Rows[0].PSObject.Properties.Remove('Line')
Confirm-LinuxSaved $record $true 'legacy real-time export'
$record.Mdatp.Count=999999
Confirm-LinuxSaved $record $false 'legacy real-time totals'
$record.Mdatp.Count=8
$record.Mdatp.Groups=@([pscustomobject]@{})
Confirm-LinuxSaved $record $false 'legacy bogus group'
$corrupt=@(
    @('linux-ebpf','SourceCount',@(3)),@('linux-files','Metric','Executable events'),@('linux-ebpf','SyscallIdCount',@(3)),
    @('linux-ebpf','SyscallCount',1000),@('linux-ebpf','SourceCount',2),@('linux-ebpf','Metric','File events'),
    @('linux-ebpf','InputKind','Other text'),@('linux-ebpf','Rows.1.Source','/other/renamed'),@('linux-ebpf','Groups.0.Rows',1),
    @('linux-ebpf','Groups.1.SharePct',100),@('linux-ebpf','SyscallRows.0.Id','80'),@('linux-ebpf','SyscallRows.0.Line',6),
    @('linux-ebpf','SyscallGroups.1.Id',80),@('linux-ebpf','SyscallGroups.1.Count',9),@('linux-ebpf','Groups.0.Count',@('850')),
    @('linux-ebpf','SyscallRows.0.Count',-2),@('linux-ebpf','SyscallIdCount',$true),@('linux-ebpf','SyscallGroups.0.SharePct',85),
    @('linux-ebpf','DurationMs',900),@('linux-ebpf','Rows.0.Auth',50),@('linux-files','ReportedEvents',1111),
    @('linux-files','ListedPct',99),@('linux-files','RemainingEvents',2),@('linux-files','ReportedSeconds',-1),
    @('linux-files','Rows.0.Notify',5),@('linux-files','DeclaredSources',1),@('linux-files','ReportedRate','77.3333'),
    @('linux-structured','Rows.0.Auth',9),@('linux-structured','Rows.0.PidCount',-1),@('linux-structured','InputKind','Hot text')
)
foreach ($case in $corrupt) {
    $record=Get-Content -LiteralPath (Join-Path $OutputRoot ($case[0]+'.json')) -Raw -Encoding UTF8|ConvertFrom-Json
    $keys=$case[1].Split('.')
    $item=$record.Mdatp
    if ($keys.Count -gt 1) { $item=$item.($keys[0])[[int]$keys[1]] }
    $item.($keys[-1])=$case[2]
    $blocked=$false
    try {
        $json=$record|ConvertTo-Json -Depth 15 -Compress
        & (Get-Module MSDefender) {param($src) ConvertFrom-DefenderReportJson $src 'local'} $json|Out-Null
    } catch { if ($_.Exception.Message -like '*Invalid mdatp*') {$blocked=$true} else { throw } }
    Confirm-Linux $blocked "corrupt $($case[1])"
}
$paths=@('linux-ebpf','linux-files','linux-executables','linux-structured')|ForEach-Object {Join-Path $OutputRoot "$_.json"}
$hidden=Export-MsDefenderDashboard -ReportPath $paths -OutputPath (Join-Path $OutputRoot 'linux-hidden.html') -Redact -Force
Confirm-Linux ([IO.File]::ReadAllText($hidden.FullName) -notmatch 'private-work|private-cli|sample-device|data sync') 'redaction withholds path and device'
foreach ($redact in $true,$false) {
    $book=Export-MsDefenderWorkbook -ReportPath $paths -OutputPath (Join-Path $dir "linux-$redact.xlsx") -Redact:$redact
    $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    function Read-LinuxPart([string]$Part) {
        $reader=[IO.StreamReader]::new($archive.GetEntry($Part).Open())
        try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    try {
        $tabs=@((Read-LinuxPart 'xl/workbook.xml').workbook.sheets.sheet.name)
        $sheets=@{MdatpSummary=4;MdatpSources=7;MdatpSyscalls=2}
        if ($redact) {
            Confirm-Linux ('MdatpRecords' -notin $tabs -and 'MdatpSyscallRows' -notin $tabs) 'no original rows in alias export'
        } else { $sheets.MdatpRecords=11;$sheets.MdatpSyscallRows=5 }
        foreach ($name in $sheets.Keys) {
            $idx=[array]::IndexOf($tabs,$name)+1
            Confirm-Linux ($idx -gt 0) "sheet $name"
            $part=Read-LinuxPart "xl/worksheets/sheet$idx.xml"
            Confirm-Linux ($part.worksheet.sheetData.row.Count -eq $sheets[$name]+1) "record count in $name"
            if ($redact) { Confirm-Linux ($part.InnerText -notmatch 'private-work|private-cli|sample-device|data sync') "redaction in $name" }
            if ($name -eq 'MdatpSyscalls') { Confirm-Linux ($part.worksheet.sheetData.row[1].InnerText.Contains('8000')) 'grouped syscalls' }
        }
    } finally { $archive.Dispose() }
}
Write-Host "[PASS] $($checks.Count) offline Linux event, eBPF, coverage and export checks."
