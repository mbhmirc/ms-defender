#Requires -Version 5.1
# Synthetic protection logs. The inline and block representations coexist.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'impact-log')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Impact([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Process log failed for $Name"}
    $checks.Add($Name)
}
$clock='2026-03-05T05:30:25.123'
$a='ProcessImageName: compile.exe, Pid: 177, TotalTime: 270, Count: 9, MaxTime: 150, MaxTimeFile: D:\Test\notes, first.txt, EstimatedImpact: 56%'
$b='ProcessImageName: , Pid: 0, TotalTime: 0, Count: 1, MaxTime: 0, MaxTimeFile: D:\Test\other.txt, EstimatedImpact: 0%'
$c='Per-process counts:ProcessImageName: library, test.exe, TotalTime: 1100, Count: 3, MaxTime: 933, MaxTimeFile: D:\Test\file.zip->entry, EstimatedImpact: 37%'
$lines=@(
    "$clock $a"
    "$clock $b"
    "$clock $c"
    "$clock $($a.Replace('177','199').Replace('56%','88%'))"
    "$clock $($a.Replace('270','2147483648'))"
    "$clock $($a.Replace('56%','120%'))"
    "$clock $($a.Replace('Pid: 177','Pid: 4294967296'))"
    "$clock $($a.Replace('270','2'))"
    "$clock $($a.Replace('Count: 9','Count: 0'))"
    "$clock $($a.Replace('270','9999999999999999999999'))"
    "$clock $($a.Replace('MaxTimeFile','OtherField'))"
    "$clock $($a.Replace('Count: 9','Count: not-a-number'))"
    '2026-03-05T12:15:12.000Z'
    'ProcessImageName: legacy.exe'
    'EstimatedImpact: Low'
    'ProcessPath: D:\Test\example.exe'
    'Estimated impact = 19%'
    ''
    'ProcessImageName: orphan.exe'
    ''
    'EstimatedImpact: High'
    ''
    'ProcessName: earlier.exe'
    '2026-03-05T18:24:09Z EstimatedImpact: 77%'
    ''
    '2026-03-05T18:25:00Z ProcessImageName: other.exe'
    '2026-03-05T18:25:01Z ProcessImageName: separate.exe'
    'EstimatedImpact: High'
    ''
    'Dynamic signature dropped'
    'Dynamic Signature Type: Example'
    'PathExclusion: C:\Test\old'
)
$log=Join-Path $dir 'MPLog-Example.log'
[IO.File]::WriteAllLines($log,$lines,[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines((Join-Path $dir 'MPLog-Second.log'),[string[]]@("2026-03-06T00:02:00Z $a"),[Text.Encoding]::UTF8)
$cab=Get-MsDefenderCabIntelligence -ExtractedDirectory $dir
$mp=$cab.MPLogHighlights
Check-Impact ($mp.ImpactRecordCount -eq 9 -and $mp.ImpactRecords.Count -eq 9) 'independent inline and legacy observations'
$stats=$mp.ImpactCoverage
Check-Impact ($stats.Inline -eq 6 -and $stats.Block -eq 3 -and $stats.Rejected -eq 7) 'malformed records stay out of legacy fallback'
Check-Impact ($stats.Omitted -eq 0 -and $stats.Unnamed -eq 1 -and $stats.Retained -eq 9) 'coverage, including unnamed records'
$items=$mp.ImpactRecords
function Row-At([int]$Line) {
    $observations=@($items|Where-Object { $_.SourceLog -eq 'MPLog-Example.log' -and $_.Line -eq $Line })
    if ($observations.Count -ne 1) {throw "Source line $Line was missing or duplicated."}
    $observations[0]
}
$first=Row-At 1
Check-Impact ($first.Timestamp -ceq $clock -and $first.ProcessImageName -ceq 'compile.exe' -and $first.Pid -eq 177) 'preserve clock, image and PID'
Check-Impact ($first.MaxTimeFile -ceq 'D:\Test\notes, first.txt' -and $first.MaxTimeMs -eq 150 -and $first.TotalTimeMs -eq 270 -and
    $first.Count -eq 9 -and $first.EstimatedImpact -eq '56%' -and $first.ImpactPercent -eq 56) 'typed times, counts and paths with commas'
$empty=Row-At 2
Check-Impact ($null -eq $empty.ProcessImageName -and $empty.Pid -eq 0 -and $empty.ImpactPercent -eq 0) 'unknown process retained without attribution'
$prefix=Row-At 3
Check-Impact ($prefix.ProcessImageName -eq 'library, test.exe' -and $null -eq $prefix.Pid -and $prefix.MaxTimeFile -like '*->entry') 'older format without PID'
Check-Impact ((Row-At 4).ImpactPercent -eq 88 -and (Row-At 5).TotalTimeMs -eq 2147483648L) 'alternate PIDs and 64-bit duration'
Check-Impact ((Row-At 14).EstimatedImpact -eq 'Low' -and $null -eq (Row-At 14).ImpactPercent -and (Row-At 16).ImpactPercent -eq 19) 'qualitative and numeric block values'
Check-Impact ((Row-At 27).ProcessImageName -eq 'separate.exe' -and $items[0].SourceLog -eq 'MPLog-Second.log') 'no cross-event attribution and most recent first'
Check-Impact ($mp.DynamicSignatureDropCount -eq 1 -and $mp.ExclusionMentions.Paths.Count -eq 1) 'other evidence survives'
Check-Impact (@($items|Where-Object { $_.EstimatedImpact -eq '77%' -or ($_.PSObject.Properties['ProcessImageName'] -and $_.ProcessImageName -like '*TotalTime*') }).Count -eq 0) 'no joined line or stale attribution'
& (Get-Module MSDefender) {
    param($inline)
    $state=New-ImpactBuffer -Limit 1
    foreach($n in 1,2,3) {Add-ImpactObservation $state $inline '' 'sample' $n}
    if ($state.Coverage.Inline -ne 3 -or $state.Rows.Count -ne 1 -or $state.Coverage.Omitted -ne 2) {throw 'Count limit failed.'}
    $state=New-ImpactBuffer -CharacterLimit 20
    Add-ImpactObservation $state 'ProcessName: a-very-long-block-name.exe' '' 'sample' 1
    Add-ImpactObservation $state 'EstimatedImpact: Low' '' 'sample' 2
    if ($state.Rows.Count -or $state.Coverage.Block -ne 1 -or $state.Coverage.Omitted -ne 1) {throw 'Field budget failed.'}
} $a
# .NET matches any Unicode decimal digit with \d, but the casts accept ASCII only.
$digit=[string][char]0x0665
$foreign=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'impact-digits')).FullName
[IO.File]::WriteAllLines((Join-Path $foreign 'MPLog-Digits.log'),[string[]]@(
    "$clock $($a.Replace('Pid: 177',"Pid: $digit"))"
    "$clock $($a.Replace('270',"27$digit"))"
    "$clock $($a.Replace('Count: 9',"Count: $digit"))"
    "$clock $($a.Replace('MaxTime: 150',"MaxTime: $digit"))"
    "$clock $($a.Replace('56%',"$digit%"))"
    '2026-03-05T12:15:12.000Z'
    'ProcessImageName: legacy.exe'
    "EstimatedImpact: $digit%"
    "$clock $a"
),[Text.Encoding]::Unicode)
[IO.File]::WriteAllText((Join-Path $foreign 'DeviceControlInfo.txt'),'State: Enabled',[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines((Join-Path $foreign 'MPDeviceControl-1.log'),[string[]]@(
    "IsAvailable[$digit]"
    'fDeviceControlEnabled[1]'
    'fDeviceControlPolicyPresent[99999999999]'
),[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines((Join-Path $foreign 'MPStateInfo.txt'),[string[]]@("Threat Stats: Threats($digit) Suspicious(1)"),[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines((Join-Path $foreign 'FltmcInfo.txt'),[string[]]@("OddFilter $digit 328000 0",'LongFilter 99999999999 328001 0','WdFilter 7 328010 0'),[Text.Encoding]::Unicode)
$foreignCab=Get-MsDefenderCabIntelligence -ExtractedDirectory $foreign
$odd=$foreignCab.MPLogHighlights
Check-Impact ($odd.ImpactCoverage.Rejected -eq 6 -and $odd.ImpactCoverage.Retained -eq 1 -and $odd.ImpactRecords[0].Line -eq 9) 'non-ASCII digits rejected without stopping the import'
Check-Impact ($foreignCab.DeviceControl.EnabledByPolicy -and -not $foreignCab.DeviceControl.PSObject.Properties['Available'] -and
    -not $foreignCab.DeviceControl.PSObject.Properties['PolicyPresent']) 'unreadable device control numbers left unknown'
Check-Impact ((@($foreignCab.FilterDrivers.Name) -join ',') -ceq 'WdFilter' -and $foreignCab.FilterDrivers[0].Instances -eq 7) 'filter driver counts use bounded ASCII digits'
$report=[pscustomobject]@{
    ReportMetadata=@{Kind='Audit';ComputerName='Sample';Demo=$true;GeneratedAt='2026-03-06'}
    PerformanceImpactTable=@()
    CABIntelligence=$cab
}
$inputPath=Join-Path $OutputRoot 'impact-log.json'
$report|ConvertTo-Json -Depth 15|Set-Content -LiteralPath $inputPath -Encoding UTF8
Export-MsDefenderDashboard -ReportPath $inputPath -OutputPath (Join-Path $OutputRoot 'impact-log.html') -Force|Out-Null
$redacted=Join-Path $OutputRoot 'impact-alias.html'
Export-MsDefenderDashboard -ReportPath $inputPath -OutputPath $redacted -Force -Redact|Out-Null
Check-Impact ([IO.File]::ReadAllText($redacted) -notmatch 'compile.exe|legacy.exe|MPLog-Example.log|first.txt') 'redaction discards process evidence'
$book=Export-MsDefenderWorkbook -ReportPath $inputPath -OutputPath (Join-Path $OutputRoot ("impact-log-"+[guid]::NewGuid().ToString('N')+'.xlsx'))
$zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    function Sheet-Xml([string]$Part) {
        $reader=[IO.StreamReader]::new($zip.GetEntry($Part).Open())
        try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    $names=@((Sheet-Xml 'xl/workbook.xml').workbook.sheets.sheet.name)
    $ix=[array]::IndexOf($names,'ProcessEstimates')+1
    Check-Impact ($ix -gt 0) 'workbook table'
    $sheet=Sheet-Xml "xl/worksheets/sheet$ix.xml"
    Check-Impact ($sheet.worksheet.sheetData.row.Count -eq 10 -and $sheet.OuterXml -match 'compile.exe') 'all records in workbook'
} finally { $zip.Dispose() }
Write-Host "[PASS] $($checks.Count) inline and block impact estimates, pairing and export checks."
