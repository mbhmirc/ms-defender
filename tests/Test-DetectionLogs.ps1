#Requires -Version 5.1
# Synthetic records contain digest text only. No test file is created.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'digest-logs')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Digest([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Digest projection failed for $Name"}
    $checks.Add($Name)
}
$known='275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
$different='1'*64
$hashes='SHA1:'+('a'*40)+' MD5:'+('b'*32)+' SHA256:'
$test='Virus:DOS/EICAR_Test_File'
$header='2026-03-05T05:30:25.123'
$item='file:C:\Private\unrelated.exe'
$logs=@(
    "$header DETECTIONEVENT Marker $test $item $hashes$known;"
    "$header DETECTION_ADD#1 $test $item"
    "$header DETECTION_CLEANEVENT SomeAction SomeResult 1 $test $item;"
    "$header DETECTIONEVENT Virus:Test/Example file:C:\Private\EICAR.Test $hashes$different"
    "$header DETECTIONEVENT $test $item SHA256:$known $hashes$known;"
    "$header DETECTIONEVENT $test $item $hashes$different;"
    "$header DETECTIONEVENT Other:Test/Demo $item SHA256:$known"
    "$header Detection totals: Files(9) Count(10)"
    "2026-02-31T23:59:59 DETECTION $test $item $hashes$known"
    "$header DETECTIONEVENT Marker $test $item $hashes$known trailing"
    "This file mentioned DETECTIONEVENT $test $item $hashes$known"
    "$header ProcessImageName: eicar.exe, Pid: 42, TotalTime: 9, Count: 1, MaxTime: 9, MaxTimeFile: eicar.txt, EstimatedImpact: 8%"
)
$other=@(
    "$header DETECTION $test $item $hashes$($known.ToUpperInvariant())"
    "$($header)Z DETECTION Virus:Test/Other $item $hashes$different"
    "$header Service started"
    "$header no detection or threat found"
    "$header quarantined file $item"
)
[IO.File]::WriteAllLines((Join-Path $dir 'MPLog-Example.log'),$logs,[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines((Join-Path $dir 'MPDetection-Sample.log'),$other,[Text.UnicodeEncoding]::new($false,$false))
$cab=Get-MsDefenderCabIntelligence -ExtractedDirectory $dir
Check-Digest ($null -ne $cab.PSObject.Properties['DetectionLogs']) 'typed detection records'
$data=$cab.DetectionLogs
Check-Digest ($data.Rows.Count -eq 10 -and $data.Omitted -eq 0 -and $data.Markers -eq 10) 'accept only timestamped uppercase markers and real calendar dates'
Check-Digest (($data|ConvertTo-Json -Compress -Depth 10) -notmatch '"TestLabel":\{\}') 'missing labels serialize as null'
Check-Digest (@($data.Rows|Where-Object TestDigest -eq $true).Count -eq 2) 'test content identity from a full digest trailer'
Check-Digest (@($data.Rows|Where-Object TestLabel -eq 'EICAR').Count -eq 7) 'labels are distinct from a target name'
Check-Digest (@($data.Rows|Where-Object DigestStatus -eq 'Ambiguous').Count -eq 1 -and
    @($data.Rows|Where-Object DigestStatus -eq 'Incomplete').Count -eq 2) 'duplicate and incomplete digest columns'
Check-Digest (@($data.Rows|Where-Object DigestStatus -eq 'Label mismatch').Count -eq 1) 'disagreement between reported digest and EICAR label'
Check-Digest (@($data.Rows|Where-Object Clock -eq 'No zone').Count -eq 9 -and @($data.Rows|Where-Object Clock -eq 'UTC').Count -eq 1) 'do not assume UTC'
Check-Digest ($data.Digests.Count -eq 2 -and @($data.Digests|Where-Object Sources -eq 2).Count -eq 2) 'same bytes in different log members'
$g=$data.Digests|Where-Object TestDigest -eq $true
Check-Digest ($g.Sha256 -ceq $known.ToUpperInvariant() -and $g.MPLog -eq 1 -and $g.MPDetection -eq 1 -and $g.Records -eq 2) 'one test digest across log types'
Check-Digest (@($data.Rows|Where-Object {$_.Marker -eq 'DETECTION_CLEANEVENT' -and -not $_.Sha256}).Count -eq 1) 'no digest propagated by name or time'
Check-Digest (($data|ConvertTo-Json -Depth 10) -notmatch 'unrelated|Private|SomeResult|quarantined|Protective action|MD5:|SHA1:') 'no resource names, action text or applied verdict'
Check-Digest ($cab.RecentDetections.Count -eq 2 -and ($cab.RecentDetections -join ',') -notmatch 'unrelated|Private') 'legacy hints omit raw paths and negations'
Check-Digest ($cab.MPLogHighlights.ImpactRecords.Count -eq 1) 'other log parser preserved'
foreach ($row in $data.Rows) {
    if ($row.SourceHash -ne (Get-FileHash -LiteralPath (Join-Path $dir $row.SourceFile)).Hash -or $row.Line -lt 1) {
        throw 'Missing original log digest or line number.'
    }
}
$example=[pscustomobject]@{
    ReportMetadata=@{Kind='Audit';ComputerName='Sample';Demo=$true;GeneratedAt='2026-03-06'}
    PerformanceImpactTable=@()
    CABIntelligence=$cab
}
$inputPath=Join-Path $OutputRoot 'detection-logs.json'
$example|ConvertTo-Json -Depth 15|Set-Content -LiteralPath $inputPath -Encoding UTF8
Export-MsDefenderDashboard -ReportPath $inputPath -OutputPath (Join-Path $OutputRoot 'detection-logs.html') -Force|Out-Null
$out=Join-Path $OutputRoot 'detection-logs-redacted.html'
Export-MsDefenderDashboard -ReportPath $inputPath -OutputPath $out -Redact -Force|Out-Null
Check-Digest ([IO.File]::ReadAllText($out) -notmatch "$known|MPDetection-Sample|MPLog-Example") 'no detection records in a redacted export'
Write-Host "[PASS] $($checks.Count) independent digest, untrusted input and log-marker checks."
