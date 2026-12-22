#Requires -Version 5.1
# Read saved synthetic command logs only. No command in the data is executed.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('cmd-log-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-CommandLog([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Saved command evidence failed for $Name"}
    $checks.Add($Name)
}
$main=Join-Path $src 'MpCmdRun-System.log'
$back=$main+'.bak'
$bar='-'*85
$header='MpCmdRun: Command Line: "C:\Secret Folder\MpCmdRun.exe"'
$mark=[char]0x200e
$german='So Mrz 08 2026 01:22:30'.Replace(' ',(' '+$mark))
$lines=@(
    'ERROR: orphan hr=0x80000042'
    $bar
    "$header -SignatureUpdate -ScheduleJob -RestrictPrivileges -AccessKey 0xDEADBEEF"
    "Start Time: $mark$german"
    'No error'
    'ERROR: update failed with hr=0x80070005'
    'MpCmdRun.exe: hr = 0x80070005.'
    'Time Info - So Mrz 08 2026 01:23:15 MpCmdRun: End Time: So Mrz 08 2026 01:23:15'
    $bar
    "$header /Scan -File ""C:\Secret Folder\-AccessKey -ScheduleJob"" -ScanType 3 -OtherFlag PRIVATE"
    'Start Time: Sun Mar 08 2026 01:30:01'
    'WARNING: delayed'
    'Error code: 0x00000000'
    'MpCmdRun.exe: hr = 0x00000000.'
    'MpCmdRun: End Time: Sun Mar 08 2026 01:30:08'
    $bar
    "$header -GetFiles"
    'Start Time: 2026-03-08 01:45:00Z'
    'MpCmdRun: End Time: 2026-03-08 01:45:02Z'
    "$header -ScanExtra -private"
    'Start Time: Sun Mar 08 2026 02:50:00'
    'MpCmdRun: End Time: Sun Mar 08 2026 02:49:59'
    "$header -IdleTask"
    'Start Time: Mon Mar 08 2026 02:30:34'
    'MpCmdRun: End Time: Sun Mar 08 2026 02:30:35'
    "$header -Scan"
    'Start Time: Sun Mar 08 2026 03:00:00'
    'Start Time: Sun Mar 08 2026 03:00:30'
    'MpCmdRun: End Time: Sun Mar 08 2026 03:02:21'
    "$header -Scan"
    'Start Time: Sun Mar 08 2026 03:00:01'
    'MpCmdRun.exe: hr = 0x00000001.'
    'MpCmdRun.exe: hr = 0x80000000.'
    'MpCmdRun: End Time: Sun Mar 08 2026 03:00:08'
    "$header GetDeviceTicket -AccessKey TOPSECRET"
    'Start Time: 2026-03-08 03:15:00Z'
    'MpCmdRun: End Time: Sun Mar 08 2026 03:15:04'
    "$header -Trace"
    ('q'*8193)
    'MpCmdRun: End Time: Sun Mar 08 2026 03:30:00'
    "$header -SignatureUpdate"
    'Start Time: 2026-03-08'
    "$header -GetFiles"
    'MpCmdRun: End Time: 2026-03-08'
    "$header -ValidateMapsConnection"
)
$previous=@(
    'MpCmdRun: End Time: 2026-03-08'
    'MpCmdRun: Command Line: "C:\Elsewhere\NotMpCmdRun.exe" -Scan'
    'Start Time: Sun Mar 08 2026 00:01:00'
    'MpCmdRun: End Time: Sun Mar 08 2026 00:02:00'
    "$header -PerformanceReport -RecordingPath C:\Secret\recording.etl -TopScans 20"
    'Start Time: 2026-03-08 00:15:00Z'
    'ERROR: A problem'
    $bar
    'MpCmdRun: End Time: 2026-03-08 00:15:02Z'
)
[IO.File]::WriteAllLines($main,$lines,[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines($back,$previous,[Text.UnicodeEncoding]::new($false,$false))
$direct=Get-MsDefenderCabIntelligence -ExtractedDirectory $src
Check-CommandLog ($direct.PSObject.Properties['CommandHistory'] -ne $null) 'transaction history'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package=Join-Path $dir 'commands.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($src,$package)
$import=Import-MsDefenderSupportBundle -Path $package -OutputPath (Join-Path $dir 'bundle')
$saved=Get-Content -LiteralPath $import.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
foreach ($cab in $direct,$saved.CABIntelligence) {
    $log=$cab.CommandHistory
    $s=@($log.Sources|Where-Object Copy -eq 'Current')[0]
    $b=@($log.Sources|Where-Object Copy -eq 'Backup')[0]
    $runs=@($log.Attempts|Where-Object SourceId -eq $s.Id)
    $prev=@($log.Attempts|Where-Object SourceId -eq $b.Id)
    Check-CommandLog ($runs.Count -eq 12 -and $prev.Count -eq 2 -and $s.Lines -eq $lines.Count -and $s.LongLines -eq 1) 'precise log boundaries'
    Check-CommandLog ($s.Sha256 -eq (Get-FileHash -LiteralPath $main).Hash -and $s.Verified -and $b.Sha256 -eq (Get-FileHash -LiteralPath $back).Hash) 'single-handle hashes'
    $a=$runs[0]
    Check-CommandLog ($a.HeaderLine -eq 3 -and $a.StartLine -eq 4 -and $a.EndLine -eq 8 -and $a.Command -eq 'SignatureUpdate' -and $a.Level -eq 'Error') 'three markers and header'
    Check-CommandLog ($a.Start -eq '2026-03-08 01:22:30' -and $a.End -eq '2026-03-08 01:23:15' -and $a.Clock -eq 'Local' -and $a.Seconds -eq 45 -and $a.DetailLines -eq 4) 'German date markers and appended footer'
    Check-CommandLog ($a.ErrorLines -eq 2 -and $a.WarningLines -eq 0 -and $a.ReturnCode -eq '0x80070005' -and $a.FirstCode -eq '0x80070005') 'line count and HRESULT'
    Check-CommandLog ($a.Options -eq 'ScheduleJob, RestrictPrivileges, AccessKey' -and $a.UnknownOptions -eq 0) 'option names only'
    $scan=$runs[1]
    Check-CommandLog ($scan.Level -eq 'Warning' -and $scan.Seconds -eq 7 -and $scan.WarningLines -eq 1 -and $scan.ErrorLines -eq 0 -and $scan.ReturnCode -eq '0x00000000') 'English wall clock and zero status'
    Check-CommandLog ($scan.Command -eq 'Scan' -and $scan.Options -eq 'File, ScanType' -and $scan.UnknownOptions -eq 1) 'recognise switches outside quotes only'
    Check-CommandLog ($runs[2].Clock -eq 'UTC' -and $runs[2].Seconds -eq 2 -and $runs[2].Level -eq 'Information') 'explicit UTC'
    Check-CommandLog ($runs[3].Command -eq 'Other' -and $runs[3].Clock -eq 'Reversed' -and $null -eq $runs[3].Seconds) 'exact command and backward clocks'
    Check-CommandLog ($runs[4].Clock -eq 'Invalid' -and $null -eq $runs[4].Seconds) 'weekday mismatch'
    Check-CommandLog ($runs[5].Clock -eq 'Conflict' -and $null -eq $runs[5].Seconds) 'duplicate starts'
    Check-CommandLog ($runs[6].ReturnConflict -and $null -eq $runs[6].ReturnCode -and $runs[6].ErrorLines -eq 1) 'contradictory HRESULTs'
    Check-CommandLog ($runs[7].Clock -eq 'Mixed' -and $null -eq $runs[7].Seconds) 'no bridge between local and UTC'
    Check-CommandLog ($runs[8].Damaged -and $runs[8].EndLine -eq 40) 'retained block with damaged line'
    Check-CommandLog (-not $runs[9].EndLine -and -not $runs[11].EndLine -and -not $prev[1].EndLine -and $runs[10].EndLine -eq 44) 'new command, separator, end of file or other member clears active record'
    Check-CommandLog ($prev[0].Command -eq 'Other' -and $prev[1].Options -eq 'RecordingPath, TopScans') 'backup and executable boundary'
    $first=@($log.Signals|Where-Object {$_.SourceId -eq $s.Id -and $_.Line -eq 1})[0]
    Check-CommandLog ($first.Level -eq 'Error' -and $null -eq $first.AttemptId -and $first.Code -eq '0x80000042') 'orphan markers remain unassigned'
    $summary=$cab.MpCmdRunLogs
    Check-CommandLog ($summary.Commands -eq 14 -and $summary.Ended -eq 11 -and $summary.WithMarkers -eq 3 -and $summary.FailureEventCount -eq 5 -and $summary.UnscopedMarkers -eq 1) 'summary identities from transactions'
    Check-CommandLog (($cab|ConvertTo-Json -Depth 20) -notmatch '0xDEADBEEF|Secret|PRIVATE|OtherFlag|\.exe|ScanExtra|recording.etl|TOPSECRET|earlier fragment') 'no command values, diagnostic text or secret-bearing path'
}
$one=Import-MsDefenderSupportBundle -Path $main -OutputPath (Join-Path $dir 'single') -IncludeLogContext
$local=Get-Content -LiteralPath $one.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
Check-CommandLog ($local.CABIntelligence.CommandHistory.Attempts.Count -eq 12 -and $local.ReportMetadata.SourceSha256 -eq (Get-FileHash -LiteralPath $main).Hash) 'isolated single-log input'
Check-CommandLog (($local|ConvertTo-Json -Depth 20) -notmatch 'DEADBEEF|TOPSECRET|C:\\\\Secret') 'log context does not capture command arguments'
$dup=[IO.Directory]::CreateDirectory((Join-Path $src 'copy')).FullName
[IO.File]::Copy($main,(Join-Path $dup 'MpCmdRun-System.log'))
$copies=Get-MsDefenderCabIntelligence -ExtractedDirectory $src
Check-CommandLog ($copies.CommandHistory.Attempts.Count -eq 14 -and $copies.CommandHistory.Sources.Count -eq 3 -and @($copies.CommandHistory.Sources|Where-Object DuplicateOf).Count -eq 1) 'identical byte streams contribute once'
$extra=[IO.Directory]::CreateDirectory((Join-Path $dir 'locale')).FullName
$en=@(
    "$header -Scan"
    'Start Time: Nov 03 2025 9:08:19'
    'End Time: Nov 3 2025 09:08:21'
    "$header -SignatureUpdate"
    'Start Time: Mon Nov 3 2025 09:08:22'
    'End Time: Mon Nov 3 2025 09:09:22'
    "$header -GetFiles"
    'Start Time: 2026-02-29 01:15:00Z'
    'End Time: 2026-03-01 01:15:00Z'
    "$header -Scan -File ""C:\Secret\MpCmdRun: End Time: Sun Mar 08 2026 03:00:08"""
    'Start Time: Sun Mar 08 2026 03:00:08'
    'End Time: Sun Mar 08 2026 03:00:11'
)
[IO.File]::WriteAllLines((Join-Path $extra 'MpCmdRun.log'),$en,[Text.UTF8Encoding]::new($false))
$variant=(Get-MsDefenderCabIntelligence -ExtractedDirectory $extra).CommandHistory
Check-CommandLog ($variant.Attempts[0].Seconds -eq 2 -and $variant.Attempts[0].Clock -eq 'Local') 'English short hour, weekday omitted, unprefixed end marker'
Check-CommandLog ($variant.Attempts[1].Seconds -eq 60 -and $variant.Attempts[1].Clock -eq 'Local') 'unprefixed footer and unpadded date'
Check-CommandLog ($variant.Attempts[2].Clock -eq 'Invalid' -and $null -eq $variant.Attempts[2].Seconds) 'invalid leap day'
Check-CommandLog ($variant.Attempts[3].Seconds -eq 3) 'a footer in the command does not close the record'
$typed=[IO.Directory]::CreateDirectory((Join-Path $dir 'typed')).FullName
$forms=@(
    'MpCmdRun -Scan -ScanType 1'
    '"C:\Program Files\Windows Defender\MpCmdRun" -Scan -ScanType 1'
    'C:\Program Files\Windows Defender\MpCmdRun.exe -Scan -ScanType 1'
    'C:\Program Files\Windows Defender\mpcmdrun -Scan -ScanType 1'
    '\\server\share name\MpCmdRun.exe -Scan -ScanType 1'
    '.\MpCmdRun -Scan -ScanType 1'
    'NotMpCmdRun -Scan -ScanType 1'
    'C:\Program Files\NotMpCmdRun.exe -Scan -ScanType 1'
    'C:\Program Files\My MpCmdRun.exe -Scan -ScanType 1'
    'MpCmdRun.exe.bak -Scan -ScanType 1'
    'MpCmdRunner -Scan -ScanType 1'
    'C:\Tools\other.exe -File C:\Tools\MpCmdRun.exe -Scan -ScanType 1'
    'C:\Tools\other.exe Tools\MpCmdRun.exe -Scan -ScanType 1'
    'C:\Tools\other C:\Tools\MpCmdRun.exe -Scan -ScanType 1'
)
[IO.File]::WriteAllLines((Join-Path $typed 'MpCmdRun.log'),[string[]]@($forms|ForEach-Object {"MpCmdRun: Command Line: $_"}))
$spoken=(Get-MsDefenderCabIntelligence -ExtractedDirectory $typed).CommandHistory.Attempts
Check-CommandLog ((@($spoken.Command) -join ',') -ceq ((@('Scan')*6+@('Other')*8) -join ',')) 'extension optional and unquoted paths with spaces, separator required'
Check-CommandLog (@($spoken[0..5]|Where-Object Options -cne 'ScanType').Count -eq 0) 'switches kept for every accepted spelling'
$edge=[IO.Directory]::CreateDirectory((Join-Path $dir 'boundary')).FullName
$untrusted=@(
    "$header -Scan"
    'ERROR: rejected -AccessKey 0xDEADBEEF hr=0x80070005'
    'ERROR: C:\Private\hr=0xDEADBEEF was rejected'
    'ERROR: rejected -File "C:\Folder hr=0xDEADBEEF"'
    'ERROR: rejected -AccessKey hr=0xDEADBEEF'
    'ERROR: rejected -AccessKey 0xDEADBEEF'
    'ERROR: C:\Private\test.exe failed (0x80004005)'
    'WARNING: item 0xDEADBEEF missing'
    'NotMpCmdRun: End Time: 2026-03-08 01:45:02Z'
    'ERROR: update failed'
    'Completed.MpCmdRun: End Time: 2026-03-08 01:45:03Z'
    "$header -Scan"
    "MpCmdRun:$([char]0) Command Line: MpCmdRun.exe -SignatureUpdate"
    'ERROR: update failed'
    'MpCmdRun.exe: hr = 0x80000001.'
    'End Time: 2026-03-08 01:45:08Z'
    "$header -Scan"
    ("$header -SignatureUpdate $([char]0)"+('d'*8193))
    'ERROR: failed'
    'MpCmdRun.exe: hr = 0x80000002.'
    'End Time: 2026-03-08 01:45:18Z'
)
$edgePath=Join-Path $edge 'MpCmdRun.log'
[IO.File]::WriteAllLines($edgePath,$untrusted,[Text.Encoding]::Unicode)
$data=Get-MsDefenderCabIntelligence -ExtractedDirectory $edge
$set=$data.CommandHistory
Check-CommandLog (($data|ConvertTo-Json -Depth 20) -notmatch 'DEADBEEF|Private' -and $set.Signals[0].Code -eq '0x80070005' -and $set.Attempts[0].FirstCode -eq '0x80070005') 'error status ignores arguments, filenames and quoted labels'
Check-CommandLog ($set.Signals[5].Code -eq '0x80004005' -and @($set.Signals|Where-Object Code).Count -eq 4) 'only labelled failure code or return recorded'
Check-CommandLog ($set.Attempts[0].EndLine -eq 11 -and $set.Attempts[0].ErrorLines -eq 7) 'ignore lookalike footer and accept fused sentence'
Check-CommandLog ($set.Sources[0].Malformed -eq 1 -and $set.Sources[0].LongLines -eq 1) 'long damaged line counted once'
Check-CommandLog ($set.Attempts.Count -eq 3 -and $data.MpCmdRunLogs.UnscopedMarkers -eq 4 -and @($set.Signals|Where-Object {$_.Line -gt 11 -and $_.AttemptId}).Count -eq 0) 'corrupt headers isolate the following markers'
Check-CommandLog (-not $set.Attempts[1].EndLine -and -not $set.Attempts[2].ReturnCode -and $set.Attempts[2].Damaged) 'cutoff attempts cannot acquire a later result'
$deepName=('a'*130)+'/'+('b'*130)+'/MpCmdRun.log'
$z=Join-Path $dir 'deep.zip'
$archive=[IO.Compression.ZipFile]::Open($z,[IO.Compression.ZipArchiveMode]::Create)
try { $null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$edgePath,$deepName) }
finally {$archive.Dispose()}
$depth=Import-MsDefenderSupportBundle -Path $z -OutputPath (Join-Path $dir 'deep')
$deepBook=Export-MsDefenderWorkbook -ReportPath $depth.JsonReport -OutputPath (Join-Path $dir 'deep.xlsx')
$deepLog=[IO.File]::ReadAllText($depth.JsonReport)
Check-CommandLog ($deepLog.Contains($deepName) -and $deepBook.Length -gt 0 -and $deepLog -notmatch 'DEADBEEF') 'long member name survives import, reopen and workbook export'
Copy-Item -LiteralPath $depth.JsonReport -Destination (Join-Path $OutputRoot 'cmd-deep.json') -Force
$statusMessages=@(
    'MpCmdRun: -Scan failed (0x80070005)'
    'Operation failed (0x80070005).'
    'MpCmdRun: -SignatureUpdate failed (0x80070005), see below.'
    'ERROR: cannot open C:\logs\batch;hr=0xDEADBEEF,part.txt hr=0x80070005'
    "ERROR: rejected -AccessKey 'prefix hr=0xDEADBEEF expired' hr=0x80070005"
    'ERROR: previous hr=0x00000000; update failed hr=0x80070005. Retrying'
    'ERROR: value -File "item hr=0xDEADBEEF expired" hr=0x80070005'
    'ERROR: previous step failed hr=0x80070005. No error in next step'
)
$otherMessages=@(
    'Scanning "C:\reports hr=0xDEADBEEF old.txt"'
    'Scanning C:\reports\error\0xDEADBEEF'
    "Receiving -AccessKey 'prefix hr=0xDEADBEEF expired'"
    'Old value hr=0x00000000. No failure'
    'No error. Last step failed'
)
[IO.File]::WriteAllLines($edgePath,@("$header -Scan")+$statusMessages+$otherMessages,[Text.Encoding]::Unicode)
$diagnosed=(Get-MsDefenderCabIntelligence -ExtractedDirectory $edge).CommandHistory
Check-CommandLog (($diagnosed|ConvertTo-Json -Depth 20) -notmatch 'DEADBEEF' -and @($diagnosed.Signals|Where-Object Code -eq '0x80070005').Count -eq $statusMessages.Count) 'privacy in paths and quoted text and sentence punctuation'
Check-CommandLog ($diagnosed.Signals.Count -eq $statusMessages.Count+1 -and $diagnosed.Signals[-1].Line -eq (1+$statusMessages.Count+$otherMessages.Count)) 'path-like diagnostics and benign clauses cannot alter the status of another clause'
$module=Get-Module MSDefender
$raw=[IO.File]::ReadAllText($one.JsonReport)
$null=& $module {param($inputText) ConvertFrom-DefenderReportJson $inputText 'synthetic log'} $raw
foreach ($tamper in 'hidden','mislabel','relink','context','source','stage','line','secret','clock','timer','summary','invalidId','range','orphan','option','marker','count','return','scoped','sourceOrder','nonmonotone','footer','details','excess','missingRepeat','warningCode','lowCode','returnWarning') {
    $old=ConvertFrom-Json -InputObject $raw
    $log=$old.CABIntelligence.CommandHistory
    $a=$log.Attempts[0]
    switch ($tamper) {
        hidden {$a.Options='AccessKey 0xDEADBEEF'}
        mislabel {$a.Level='Information'}
        relink {$a.SourceId=2}
        context {$log.Signals[1].AttemptId=2}
        source {$log.Sources[0].Sha256='A'*64}
        stage {$a.Command='Scan'}
        line {$a.HeaderLine=0}
        secret {$a.FirstCode='SECRET'}
        clock {$a.Clock='UTC'}
        timer {$a.Seconds=9}
        summary {$old.CABIntelligence.MpCmdRunLogs.WithMarkers=0}
        invalidId {$a.Id=2}
        range {$a.EndLine=122}
        orphan {$log.Signals[0].AttemptId=1}
        option {$a.Options='ScanOnly'}
        marker {$log.Signals[1].Line=$a.HeaderLine}
        count {$log.Sources[0].WarningLines++}
        return {$a.ReturnCode='0x00000000'}
        scoped {$log.Signals[1].AttemptId=$null}
        sourceOrder {$log.Sources[0].Id=2}
        nonmonotone {$log.Attempts[1].HeaderLine=$a.EndLine}
        footer {$a.StartLine=$a.EndLine}
        details {$a.DetailLines=1}
        excess {$a.DetailLines=$a.LastLine-$a.HeaderLine}
        missingRepeat {$log.Attempts[5].DetailLines=2}
        warningCode {$log.Signals[3].Code='0x00000000'}
        lowCode {$log.Signals[0].Code='0x00000000'}
        returnWarning {$log.Signals[3].ReturnValue=$true;$log.Signals[3].Code='0x00000000';$log.Attempts[1].ReturnCode='0x00000000'}
    }
    $changed=ConvertTo-Json -InputObject $old -Depth 30 -Compress
    $rejected=$false
    try { $null=& $module {param($t) ConvertFrom-DefenderReportJson $t 'synthetic log'} $changed }
    catch { $rejected=$_.Exception.Message -like '*Invalid command history*' }
    Check-CommandLog $rejected "reject forged command log $tamper"
}
Copy-Item -LiteralPath $import.HtmlReport -Destination (Join-Path $OutputRoot 'cmd-attempts.html') -Force
Copy-Item -LiteralPath $one.HtmlReport -Destination (Join-Path $OutputRoot 'cmd-single.html') -Force
Copy-Item -LiteralPath $one.JsonReport -Destination (Join-Path $OutputRoot 'cmd-single.json') -Force
[IO.File]::Copy($main,(Join-Path $OutputRoot 'cmd-example.log'),$true)
Write-Host "[PASS] $($checks.Count) command parsing, locale, time, return and privacy checks."
