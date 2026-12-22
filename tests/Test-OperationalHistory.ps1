#Requires -Version 5.1
# Header-based CAB operational logs do not carry the full event XML.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'operational-cab')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Recorded([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Operational text failed for $Name"}
    $checks.Add($Name)
}
$scan='864361ab-ee44-42b3-8670-772dcb6e505c'
$stamp='3/4/2026 10:11:12 AM'
$sep='*'*76
function Header-For([int]$Id,[string]$Provider='Microsoft-Windows-Windows Defender') {
    ($stamp,$Provider,'Info','','',[string]$Id,'Category','(PID:7 - TID:9)') -join [char]9
}
$current=@(
    '2026-03-01 02:10:35 Event ID: 5007'
    'Ignore descriptive text with ID 1116 or 1117.'
    $sep
    Header-For 1000
    "Scan ID: {$scan}"
    $sep
    Header-For 1001
    "Scan ID: {$scan}"
    'Scan Time: 00:01:53'
    $sep
    Header-For 2010
    'Current security intelligence Version: 1.33.4.0'
    $sep
    Header-For 1116 'Other'
    'Name: Virus:DOS/EICAR_Test_File'
    $sep
    Header-For 1116
    'Name: not-a-test'
    'ID: 2147483500'
    'User: not-for-publication'
    'Path: private-file'
    $sep
    Header-For 5007
    'Old Value: private-setting'
    $sep
    Header-For 2002
    'Current engine version: 1.1.345.0'
    $sep
    Header-For 2001
    'Error Code: 0x80000001'
    'Error Code: 0x00000000'
    $sep
    Header-For 1151
)
$backup=@(
    Header-For 1117
    'Name: Virus:DOS/EICAR_Test_File'
    'Action: private-action'
    'Action Status: 0'
    'Error Code: 0x00000000'
    'User: private-user'
    $sep
    Header-For 1116
    'Name: Virus:DOS/EICAR_Test_File'
    'ID: 2147483501'
    $sep
    Header-For 1000
    "Scan ID: {$scan}"
    $sep
    Header-For 1001
    'Scan ID: {00000000-0000-0000-0000-000000000000}'
    $sep
    Header-For 2000
    'Current security intelligence Version: 1.22.3.4'
    $sep
    Header-For 2003
    'Error Code: 0x80000002'
    'Error Description: private-detail'
)
[IO.File]::WriteAllLines((Join-Path $dir 'MPOperationalEvents.txt'),$current,[Text.UnicodeEncoding]::new($false,$false))
[IO.File]::WriteAllLines((Join-Path $dir 'MPOperationalEvents.txt.bak'),$backup,[Text.Encoding]::UTF8)
[IO.File]::WriteAllLines((Join-Path $dir 'NotMPOperationalEvents.txt.bak'),$backup,[Text.Encoding]::UTF8)
$cab=Get-MsDefenderCabIntelligence -ExtractedDirectory $dir
Check-Recorded ($null -ne $cab.PSObject.Properties['OperationalHistory']) 'shared reader'
$data=$cab.OperationalHistory
Check-Recorded ($data.Sources.Count -eq 2 -and $data.Headers -eq 14 -and $data.Rows.Count -eq 11) 'exact names and provider, known details, unknown headers'
$firstScan=$data.Rows|Where-Object {$_.Id -eq 1000 -and $_.Copy -eq 'Text'}
Check-Recorded ($firstScan.Line -eq 4 -and $firstScan.ScanId -eq $scan) 'BOM-less UTF-16 CRLF line boundaries'
& (Get-Module MSDefender) {
    param([string]$Path)
    $v='Folder '+[char]0x00e4+' '+[char]0x65e5
    $sample=(('one',$v,'three') -join [Environment]::NewLine)
    foreach ($encoding in [Text.UnicodeEncoding]::new($false,$false),[Text.UnicodeEncoding]::new($true,$false),
        [Text.Encoding]::Unicode,[Text.Encoding]::BigEndianUnicode,[Text.UTF8Encoding]::new($false),[Text.Encoding]::UTF8) {
        [IO.File]::WriteAllText($Path,$sample,$encoding)
        if ((Read-NormalizedTextFile $Path) -cne $sample) { throw 'Incorrect support-log decoder.' }
        $r=Open-DefenderText $Path
        try {
            if ($r.ReadLine() -cne 'one' -or $r.ReadLine() -cne $v -or $r.ReadLine() -cne 'three' -or $null -ne $r.ReadLine()) {
                throw 'Expected three distinct lines.'
            }
        } finally { $r.Dispose() }
        [IO.File]::Open($Path,'Open','ReadWrite','None').Dispose()
    }
} (Join-Path $dir 'Encoding.txt')
Check-Recorded (($data.Summary|Measure-Object -Property Headers -Sum).Sum -eq 14 -and ($data.Summary|Measure-Object -Property Selected -Sum).Sum -eq 11) 'coverage totals'
Check-Recorded ($data.Conflicts -eq 1 -and $data.Limited -eq $false) 'duplicate error code'
Check-Recorded ($data.Rows[0].Timestamp -eq $stamp -and $data.Rows[0].Line -in 1,4) 'clock and line numbers preserved'
Check-Recorded (($data.Rows | Where-Object Id -eq 2001).ErrorCode -eq $null -and
    ($data.Rows | Where-Object Id -eq 2003).ErrorCode -eq '0x80000002') 'unambiguous error codes only'
Check-Recorded (($data.Rows|Where-Object Id -eq 2000).Version -eq '1.22.3.4' -and
    ($data.Rows|Where-Object Id -eq 2002).Version -eq '1.1.345.0') 'version scoped to matching field'
$test=@($data.Rows|Where-Object TestLabel -eq 'EICAR')
Check-Recorded ($test.Count -eq 2 -and $test[0].Id -eq 1117 -and $test[0].Outcome -eq 'Response') 'test label without remediation claim'
Check-Recorded (($test|Where-Object Id -eq 1116).ThreatId -eq 2147483501L) 'numeric threat identifier'
Check-Recorded (@($data.Rows|Where-Object {$_.ScanId -eq $scan}).Count -eq 3) 'no empty GUID'
Check-Recorded ($data.Scans.Count -eq 2 -and @($data.Scans|Where-Object State -eq 'Both records').Count -eq 1 -and
    @($data.Scans|Where-Object State -eq 'Start only').Count -eq 1) 'group by file and GUID'
Check-Recorded (($data|ConvertTo-Json -Depth 10) -notmatch 'private-|not-for-publication|not-a-test|Protective action|Action Status') 'no path, name, user, action text or combined verdict'
foreach ($source in $data.Sources) {
    Check-Recorded ($source.SourceHash -eq (Get-FileHash -LiteralPath (Join-Path $dir $source.File)).Hash) 'source digest'
}
& (Get-Module MSDefender) {
    param($dir)
    $logs=@(foreach($name in 'MPOperationalEvents.txt','MPOperationalEvents.txt.bak') {
        $item=Get-Item -LiteralPath (Join-Path $dir $name)
        $item|Add-Member NoteProperty SourceMember $name
        $item|Add-Member NoteProperty MemberHash (Get-FileHash -LiteralPath $item.FullName).Hash
        $item
    })
    $few=Get-DefenderOperationalHistory $logs -Limit 1
    if (-not $few.Limited -or $few.Headers -ne 14 -or @($few.Rows|Where-Object Id -in 1116,1117).Count -ne 1 -or
        @($few.Rows|Where-Object Area -eq Scan).Count -ne 1) {throw 'Independent record caps failed.'}
} $dir
$local=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'operational-dotted')).FullName
$previousStamp=$stamp
$dates='17.03.2026 22:15:12','3.4.2026 22.15.12',"1$([char]0x0667).03.2026 22:15:12"
$records=@(foreach ($stamp in $dates) { Header-For 2001;'Error Code: 0x80000001';$sep })
$stamp=$previousStamp
[IO.File]::WriteAllLines((Join-Path $local 'MPOperationalEvents.txt'),[string[]]$records,[Text.Encoding]::Unicode)
$dayFirst=(Get-MsDefenderCabIntelligence -ExtractedDirectory $local).OperationalHistory
Check-Recorded ($dayFirst.Headers -eq 2 -and (@($dayFirst.Rows|Sort-Object Line|ForEach-Object Timestamp) -join ',') -ceq ($dates[0..1] -join ',')) 'dotted dates and times, ASCII digits only'
Check-Recorded (@($dayFirst.Rows|Where-Object ErrorCode -eq '0x80000001').Count -eq 2) 'details under dotted headers'
$archive=Join-Path $OutputRoot 'operational-input.zip'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$stream=[IO.File]::Open($archive,'Create','ReadWrite','None')
try {
    $container=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($n in 'MPOperationalEvents.txt','MPOperationalEvents.txt.bak') {
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($container,(Join-Path $dir $n),"AV/$n")|Out-Null
        }
    } finally { $container.Dispose() }
} finally { $stream.Dispose() }
$archiveReport=Import-MsDefenderSupportBundle -Path $archive -OutputPath (Join-Path $OutputRoot 'operational-report')
$r=Get-Content -LiteralPath $archiveReport.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
Check-Recorded ($r.CABIntelligence.OperationalHistory.Rows.Count -eq 11 -and $r.SupportBundle.Detections.Count -eq 0) 'text observations remain separate from native events'
Check-Recorded (@($r.SupportBundle.Files|Where-Object Status -eq 'CAB parser').Count -eq 2) 'ZIP routing'
[IO.File]::Copy($archiveReport.HtmlReport,(Join-Path $OutputRoot 'operational-report.html'),$true)
Write-Host "[PASS] $($checks.Count) operational text, backup history, privacy and cross-source separation checks."
