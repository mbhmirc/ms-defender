#Requires -Version 5.1
# Headerless build timings are data only. No package or build commands run.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('build-timing-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
if (-not (Get-Command Import-MsDefenderBuildTimings -ErrorAction SilentlyContinue)) {throw 'Expected saved build timing import.'}
$checks=0
function Confirm-Build([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Build timing failed for $Case"}
    $script:checks++
}
function Write-BuildSample([string]$Name,[string]$Text,[bool]$Bom=$false) {
    $file=Join-Path $dir $Name
    [IO.File]::WriteAllText($file,$Text,[Text.UTF8Encoding]::new($Bom))
    $file
}
function Reject-BuildSample([string[]]$Names,[string]$Case) {
    $dest=Join-Path $dir ([guid]::NewGuid().ToString('N'))
    $blocked=$false
    try { $null=Import-MsDefenderBuildTimings -Path $Names -OutputPath $dest }
    catch { $blocked=$true }
    Confirm-Build ($blocked -and (-not [IO.Directory]::Exists($dest) -or [IO.Directory]::GetFiles($dest).Count -eq 0)) "refuse $Case"
}
$linux=@(
    "1, 'pack', 1718620000.000000001, 1718620001.000000010, 1.000000009"
    "2, 'compile, project''s local code', 1718620001.125000010, 1718620004.125000010, 3.000000000"
    "3, '=SUM(3,4)', 1718620004.125000010, 1718620004.125000011, .000000001"
)
$offset=@(
    "1, 'pack --v2', 2024-10-05T13:00:00.0000000+02:00, 2024-10-05T11:00:02.0000000Z, 2.0"
    "2, 'compile, project''s local code', 2024-10-05T11:00:02.0000000Z, 2024-10-05T11:00:03.0000000+00:00, 1"
    "1, 'pack', 2024-10-06T00:00:00.0000000-05:30, 2024-10-06T00:00:01.0000000-05:30, 1"
    "2, 'compile, project''s local code', 2024-10-06T00:01:00.0000000-05:30, 2024-10-06T00:01:01.5000000-05:30, 1.5"
    "3, '=SUM(3,4)', 2024-10-06T00:01:01.5000000-05:30, 2024-10-06T00:01:01.5000001-05:30, 0.0000001"
    "4, '<sample> & copy', 2024-10-06T00:01:01.5000001-05:30, 2024-10-06T00:01:02.5000001-05:30, 1"
)
$crlf=([string][char]13+[char]10)
$posix=Write-BuildSample '[first].csv' (($linux -join [char]10)+[char]10)
$iso=Write-BuildSample 'next.CSV' ($offset -join $crlf) $true
$named=@{Path=@($posix,$iso);OutputPath=$dir}
$control=Import-MsDefenderBuildTimings @named
$data=& $module { param($Path) (Read-DefenderReport $Path).BuildTimings } $control.JsonReport
$raw=[IO.File]::ReadAllText($control.JsonReport)
Confirm-Build (-not $raw.Contains('build-timing-')) 'no parent paths'
Confirm-Build ($data.Sources.Count -eq 2 -and $data.Runs.Count -eq 3 -and $data.Steps.Count -eq 9 -and $data.Pairs.Count -eq 7) 'two source files and appended run'
for ($i=0;$i -lt 2;$i++) {
    $item=$data.Sources[$i]
    Confirm-Build ($item.Id -eq ($i+1) -and $item.Sha256 -ceq (Get-FileHash -LiteralPath $named.Path[$i]).Hash -and
        $item.FileName -ceq [IO.Path]::GetFileName($named.Path[$i]) -and $item.Bytes -eq [IO.FileInfo]::new($named.Path[$i]).Length) "source $i"
}
$a,$b,$c=$data.Runs
Confirm-Build ($a.Clock -ceq 'Unix seconds' -and $a.SpanNs -eq 4125000010L -and $a.WorkNs -eq 4000000010L -and $a.GapNs -eq 125000000) 'nanosecond arithmetic'
Confirm-Build ($b.Clock -ceq 'ISO offset' -and $b.SpanNs -eq 3000000000L -and $b.WorkNs -eq $b.SpanNs -and $b.StartUnixNs -ceq '1728126000000000000') 'offset and UTC equivalence'
Confirm-Build ($c.Pass -eq 2 -and $c.GapNs -eq 59000000000L -and $c.LongestStep -eq 2 -and $c.LongestNs -eq 1500000000) 'pass order and time between steps'
Confirm-Build ($data.Steps[1].Command -ceq "compile, project's local code" -and $data.Steps[2].Command -ceq '=SUM(3,4)' -and
    $data.Steps[-1].Command -ceq '<sample> & copy') 'commas, quotes, formulas and markup are literal'
Confirm-Build ($data.Steps[0].StartUnixNs -is [string] -and $data.Steps[0].StartUnixNs -ceq '1718620000000000001' -and
    $data.Steps[2].DurationNs -eq 1 -and $data.Steps[5].Line -eq 3) 'preserve source position and exact time'
Confirm-Build ($null -eq $a.MatchedCurrentNs -and $null -eq $a.MatchedReferenceNs -and $a.Matched -eq 0) 'reference never compared with itself'
Confirm-Build ($b.Matched -eq 1 -and $b.MatchedReferenceNs -eq 3000000000L -and $b.MatchedCurrentNs -eq 1000000000 -and
    $b.Missing -eq 1 -and $b.Changed -eq 1 -and $b.Added -eq 0) 'reference coverage'
Confirm-Build ($c.Matched -eq 3 -and $c.Added -eq 1 -and $c.MatchedCurrentNs -eq 2500000100L) 'extra step excluded'
Confirm-Build (($data.Pairs.State -join ',') -ceq 'Changed,Matched,Missing,Matched,Matched,Matched,Added') 'compare by position and command'
Confirm-Build ($data.Pairs[1].DeltaNs -ceq '-2000000000' -and $data.Pairs[1].Ratio -ceq '0.333333333' -and
    $data.Pairs[3].Ratio -ceq '0.999999991' -and $data.Pairs[5].Ratio -ceq '100.000000000') 'signed differences and ratios'
foreach ($row in $data.Pairs | Where-Object State -ne Matched) {
    Confirm-Build ($null -eq $row.Ratio -and $null -eq $row.DeltaNs) 'no comparison for unpaired stages'
}
$one=Import-MsDefenderBuildTimings -Path $posix -OutputPath $dir
$fixture=([IO.File]::ReadAllText($one.JsonReport)|ConvertFrom-Json).BuildTimings
Confirm-Build ($fixture.Runs.Count -eq 1 -and $fixture.Pairs.Count -eq 0) 'single pass'
$null=[IO.Directory]::CreateDirectory($OutputRoot)
Copy-Item -LiteralPath $control.HtmlReport -Destination (Join-Path $OutputRoot 'build-timings.html') -Force
Copy-Item -LiteralPath $control.JsonReport -Destination (Join-Path $OutputRoot 'build-timings.json') -Force
Copy-Item -LiteralPath $one.HtmlReport -Destination (Join-Path $OutputRoot 'build-one.html') -Force
# Feasible source length accounts for UTF-8 bytes, doubled quotes, ordinal,
# separators, spaces, optional BOM and the final line terminator.
$face=[char]::ConvertFromUtf32(0x1F680)
$literal="1,'$face''$face',1,2,1"
foreach ($upper in $false,$true) {
    $payload=if ($upper) {$literal.PadRight(4096)+$crlf} else {$literal}
    $name=Write-BuildSample 'exact.csv' $payload $upper
    $small=Import-MsDefenderBuildTimings -Path $name -OutputPath $dir
    $body=[IO.File]::ReadAllText($small.JsonReport)
    $v=[DefenderEvidence.BuildTimings]::Restore($body)
    Confirm-Build ($v.Steps[0].Command -ceq "$face'$face") 'ordinary supplementary characters survive'
    $size=$v.Sources[0].Bytes
    $n=if($upper){$size+1}else{$size-1}
    $badBytes=$body.Replace(('"Bytes":'+$size),('"Bytes":'+$n))
    $refused=$false
    try { $null=[DefenderEvidence.BuildTimings]::Restore($badBytes) } catch { $refused=$true }
    Confirm-Build ($refused -and $badBytes -cne $body) 'reject impossible encoded file length'
}
foreach ($scalar in 0xE0061,0x1343E,0x891,0xFFFE,0xFFFF) {
    $command="1,'a$([char]::ConvertFromUtf32($scalar))b',1,2,1"
    Reject-BuildSample (Write-BuildSample 'unicode.csv' $command) "hidden or invalid scalar $scalar"
}
$blank=Write-BuildSample 'same.csv' ([IO.File]::ReadAllText($posix))
Reject-BuildSample @($posix,$blank) 'same bytes under two names'
Reject-BuildSample @($iso,$iso) 'duplicate file'
Reject-BuildSample (Write-BuildSample 'wrong.txt' $linux[0]) 'extension'
$bad=Join-Path $dir 'non-utf.csv'
[IO.File]::WriteAllBytes($bad,[byte[]]@(255,254,48,0,49,0))
Reject-BuildSample $bad 'unexpected encoding'
foreach ($invalid in @(
    '', ' ', '1, ''x'', 1, 2', '1, x, 1, 2, 1', '1, '''', 1, 2, 1', '1, '' '', 1, 2, 1',
    '0, ''x'', 1, 2, 1', '2, ''x'', 1, 2, 1', '1, ''x'', 1, 1, 0', '1, ''x'', 2, 1, -1',
    "1,'x',1,2,1.000000001","1,'x',1,2,1e0","1,'x',1,2,1,1","1,'a'b',1,2,1",
    "1,'x',1,2.0000000001,1","1,'x',0,604801,604801","1,'x',1,9223372037,1",
    "1,'x',1,NaN,1","1,'x',1,2,1 # note","1,'x',[1],2,1","1,'x',1.0,2,1,",
    "1,'a$([char]0)b',1,2,1","1,'a$([char]0x202e)b',1,2,1","1,'$('X'*513)',1,2,1",
    $offset[0].Replace('+02:00',''),$offset[0].Replace('+02:00','+16:00'),$offset[0].Replace('10-05','02-31'),
    $offset[0].Replace('11:00:02.0000000Z','11:00:02.0000001Z'),
    ($linux[0]+$crlf+$linux[2]),($linux[0]+$crlf+$linux[0]),($linux[0]+$crlf+$offset[1]),
    ($linux[0]+$crlf+$crlf+$linux[1]),($linux[0]+$crlf+"2,'b',1718620000,1718620001,1"),
    ((0..64|ForEach-Object {"1,'x',$_,$($_+1),1"}) -join $crlf),
    ((1..513|ForEach-Object {"$_,'x',$_,$($_+1),1"}) -join $crlf)
)) {
    $file=Write-BuildSample 'invalid.csv' $invalid
    Reject-BuildSample $file "input #$checks"
}
foreach ($replace in @(
    @('"SchemaVersion":3','"SchemaVersion":3e0'),@('"SchemaVersion":3','"SchemaVersion":3.0'),
    @('"FileName":"next.CSV"','"FileName":"new\uFFFF.CSV"'),@('"Command":"pack"','"Command":"a\uDB40\uDC61b"'),
    @('"Step":2','"Step":3'),@('"Step":2','"Step":1,"Step":2'),@('"BuildTimings":','"buildTimings":'),
    @('"Matched":3','"Matched":4'),@('"DeltaNs":"-2000000000"','"DeltaNs":"-2000000001"'),
    @('"Ratio":"0.333333333"','"Ratio":"0.333333334"'),@('"State":"Changed"','"State":"Matched"'),
    @('"StartUnixNs":"1718620000000000001"','"StartUnixNs":"1718620000000000000"'),
    @('"Seconds":"1.000000009"','"Seconds":"1.00000001"'),@('"GapNs":125000000','"GapNs":125000001'),
    @('"Bytes":','"Bytes":null,"Bytes":'),@('"SpanNs":','"Extra":1,"SpanNs":'),@('"Line":1','"Line":2'),
    @('"FileName":"next.CSV"','"FileName":"../next.CSV"'),@('"Kind":"BuildTimings"','"Kind":"Other"')
)) {
    $blocked=$false
    $edited=$raw.Replace($replace[0],$replace[1])
    try {$null=[DefenderEvidence.BuildTimings]::Restore($edited)} catch { $blocked=$true }
    Confirm-Build ($blocked -and $edited -cne $raw) "invalid saved field $($replace[0])"
    $broken=Write-BuildSample 'bad.json' $edited
    $blocked=$false
    try { $null=& $module { param($Path) Read-DefenderReport $Path } $broken }
    catch { $blocked=$true }
    Confirm-Build $blocked 'reject before dashboard projection'
}
foreach ($kind in 'workbook','dashboard') {
    $blocked=$false
    try {
        if ($kind -eq 'workbook') {$null=Export-MsDefenderWorkbook -ReportPath $control.JsonReport -OutputPath (Join-Path $dir 'safe.xlsx') -Redact}
        else { $null=Export-MsDefenderDashboard -ReportPath $control.JsonReport -OutputPath (Join-Path $dir 'safe.html') -Redact }
    } catch { $blocked=$_.Exception.Message -like '*restricted data*' }
    Confirm-Build $blocked "no redacted $kind"
}
$book=Export-MsDefenderWorkbook -ReportPath $control.JsonReport -OutputPath (Join-Path $dir 'build.xlsx')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
    try {$names=$reader.ReadToEnd()} finally { $reader.Dispose() }
    foreach ($name in 'BuildSources','BuildRuns','BuildSteps','BuildPairs') {
        Confirm-Build ($names.Contains('name="'+$name+'"')) "sheet $name"
    }
} finally { $archive.Dispose() }
Write-Host "[PASS] $checks saved build timing checks."
