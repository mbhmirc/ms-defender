#Requires -Version 5.1
# Measured workload controls use synthetic files and no Defender configuration.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Benchmark([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Benchmark failed for $Test"}
        $checks.Add($Test)
    }
    function Reject-Benchmark([scriptblock]$Action,[string]$Expected) {
        $blocked=$false
        try { & $Action | Out-Null } catch { if ($_.Exception.Message -like "*$Expected*") {$blocked=$true} else { throw } }
        Confirm-Benchmark $blocked $Expected
    }
    function New-Benchmark([double[]]$Values=@(80,76,78,82,84)) {
        [pscustomobject]@{
            ReportMetadata=[ordered]@{
                ComputerName='test';WorkloadId='local';WorkloadHash=('A'*64);RealTimeProtection=$true
                Platform='Windows';LogicalProcessors=4;SyntheticWorkload=$false;InputCount=2;InputSha256=('1'*64)
                Kind='Benchmark';GeneratedAt='2026-03-05 00:00:00 UTC';Demo=$true
            }
            WorkloadMeasurement=[ordered]@{ElapsedMs=$Values;Succeeded=$true;Warmup=1}
            PerformanceImpactTable=@()
        }
    }
    $audit=[pscustomobject]@{ReportMetadata=@{Kind='Diagnostics';Demo=$true}}
    $missing=Get-DefenderVerification $audit $audit
    $absent=$missing | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    Confirm-Benchmark ($null -eq $absent.Before -and $null -eq $absent.After -and $absent.Verdict -eq 'Inconclusive') 'missing timings round trip as null'
    Confirm-Benchmark ($absent.Resources.Count -eq 6 -and @($absent.Resources | Where-Object {
        $null -ne $_.Before -or $null -ne $_.After -or $null -ne $_.Delta
    }).Count -eq 0) 'unobserved resource values round trip as null'
    $a=New-Benchmark @(100,80,105,95,115)
    $b=New-Benchmark @(70,66,74,63,79)
    $bad=New-Benchmark @(70,66,74,63,79)
    $bad.ReportMetadata.InputSha256='2'*64
    $v=Get-DefenderVerification $a $bad
    Confirm-Benchmark ($v.Verdict -eq 'Inconclusive' -and $null -eq $v.ElapsedReductionPct -and ($v.Reasons -match 'inputs')) 'different file contents even when the script is identical'
    $ok=Get-DefenderVerification $a $b
    Confirm-Benchmark ($ok.Verdict -eq 'Faster' -and $ok.InputStatus -eq 'Matched' -and $ok.ElapsedReductionPct -eq 30) 'matched content and non-overlapping elapsed times'
    Confirm-Benchmark ($ok.Before.MedianMs -eq 100 -and $ok.Before.MadMs -eq 5 -and $ok.Before.P95Ms -eq 115 -and
        $ok.Before.MinimumMs -eq 80 -and $ok.Before.MaximumMs -eq 115 -and $ok.Before.Count -eq 5) 'spread, tail and extrema'
    Confirm-Benchmark ($ok.After.MedianMs -eq 70 -and $ok.After.MadMs -eq 4 -and $ok.After.P95Ms -eq 79) 'second run distribution'
    $similar=Get-DefenderVerification $a (New-Benchmark)
    Confirm-Benchmark ($similar.Verdict -eq 'Inconclusive' -and $similar.ElapsedReductionPct -eq 20) 'clear median movement with overlapping samples remains uncertain'
    foreach ($case in @(
        @('LogicalProcessors','4'),@('LogicalProcessors',-4),@('LogicalProcessors',4.5),@('Platform',' '),@('Demo','true'),
        @('ComputerName',' '),@('WorkloadId',123),@('InputSha256','invalid'),@('InputCount',-1),@('InputCount','2'),
        @('InputCount',$false),@('InputCount',$null),@('Redacted','false'),@('PowerShellVersion','7.7.0')
    )) {
        $x=New-Benchmark @(100,99,101)
        $y=New-Benchmark @(60,61,62)
        $x.ReportMetadata[$case[0]]=$case[1]
        if ($case[0] -ne 'PowerShellVersion') { $y.ReportMetadata[$case[0]]=$case[1] }
        Confirm-Benchmark ((Get-DefenderVerification $x $y).Verdict -eq 'Inconclusive') "invalid or mismatched $($case[0])"
    }
    foreach ($n in -1,11,1.5,'1',$false) {
        $x=New-Benchmark @(100,99,101)
        $y=New-Benchmark @(60,61,62)
        $x.WorkloadMeasurement.Warmup=$n
        $y.WorkloadMeasurement.Warmup=$n
        Confirm-Benchmark ((Get-DefenderVerification $x $y).Verdict -eq 'Inconclusive') "invalid warmup $n"
    }
    foreach ($n in 0,-1,'80',$true,$null,[double]::NaN,[double]::PositiveInfinity) {
        $x=New-Benchmark @(99,100,101)
        $x.WorkloadMeasurement.ElapsedMs=@(99,100,$n)
        $out=Get-DefenderVerification $x (New-Benchmark @(60,61,62))
        Confirm-Benchmark ($out.Verdict -eq 'Inconclusive' -and $null -eq $out.BeforeMedianMs) 'do not silently drop corrupt samples'
    }
    $untracked=New-Benchmark @(70,66,74,63,79)
    $untracked.ReportMetadata.Remove('InputCount')
    $untracked.ReportMetadata.Remove('InputSha256')
    Confirm-Benchmark ((Get-DefenderVerification $a $untracked).Verdict -eq 'Inconclusive') 'only one run declares inputs'
    $old=New-Benchmark @(100,80,105,95,115)
    $old.ReportMetadata.Remove('InputCount')
    $old.ReportMetadata.Remove('InputSha256')
    $legacy=Get-DefenderVerification $old $untracked
    Confirm-Benchmark ($legacy.Verdict -eq 'Faster' -and $legacy.InputStatus -eq 'Not recorded') 'historical report comparisons retain a candid input caveat'
    foreach ($value in $false,$null,'true',1) {
        $badEnd=New-Benchmark @(70,66,74,63,79)
        $badEnd.ReportMetadata.RealTimeProtectionEnd=$value
        Confirm-Benchmark ((Get-DefenderVerification $a $badEnd).Verdict -eq 'Inconclusive') 'invalid or unknown protection at the end of the run'
    }
    $wrongType=New-Benchmark @(70,66,74,63,79)
    $wrongType.ReportMetadata.TopN='25'
    $a.ReportMetadata.TopN=25
    Confirm-Benchmark ((Get-DefenderVerification $a $wrongType).Verdict -eq 'Inconclusive') 'stringified sample limit'
    $a.ReportMetadata.Remove('TopN')
    Write-DefenderDashboard -Reports @($a,$b,$bad,$untracked) -OutputPath (Join-Path $Root 'measured-workloads.html') -Force | Out-Null

    # For offline tests no system provider, service or process sampler runs.
    function Get-MpComputerStatus { [pscustomobject]@{RealTimeProtectionEnabled=$true} }
    function Start-DefenderSampler { return }
    $dir=[IO.Directory]::CreateDirectory((Join-Path $Root ('verify-'+[guid]::NewGuid().ToString('N')))).FullName
    $first=Join-Path $dir '[first]-private.txt'
    $second=Join-Path $dir 'second-private.txt'
    [IO.File]::WriteAllText($first,'one')
    [IO.File]::WriteAllText($second,'two')
    $parameters=@{OutputPath=$dir;WorkloadId='measure';Iterations=3;Warmup=1;Workload={Write-Output 'private-output-111'}}
    $one=Measure-MsDefenderWorkload @parameters -InputPath $first,$second
    $two=Measure-MsDefenderWorkload @parameters -InputPath $second,$first -BaselineReport $one.JsonReport
    $inputReport=Read-DefenderReport $one.JsonReport
    $other=Read-DefenderReport $two.JsonReport
    Confirm-Benchmark ($inputReport.ReportMetadata.InputCount -eq 2 -and $inputReport.ReportMetadata.InputSha256.Length -eq 64 -and
        $inputReport.ReportMetadata.InputSha256 -eq $other.ReportMetadata.InputSha256 -and
        $two.Verification.InputStatus -eq 'Matched') 'reordered declared files'
    Confirm-Benchmark ($inputReport.ReportMetadata.PowerShellVersion -eq $PSVersionTable.PSVersion.ToString() -and
        $inputReport.WorkloadMeasurement.Count -eq 3 -and $inputReport.WorkloadMeasurement.MadMs -ge 0 -and
        $inputReport.WorkloadMeasurement.P95Ms -eq $inputReport.WorkloadMeasurement.MaximumMs) 'native workload statistics and runtime'
    if ($env:OS -eq 'Windows_NT') {
        Confirm-Benchmark ($inputReport.ReportMetadata.RealTimeProtectionEnd -is [bool] -and $inputReport.ReportMetadata.RealTimeProtectionEnd) 'real-time protection observed twice'
    }
    Confirm-Benchmark ($two.Verification.BaselineSha256 -eq (Get-FileHash -LiteralPath $one.JsonReport).Hash -and
        $two.Verification.CurrentSha256 -eq (Get-FileHash -LiteralPath $two.JsonReport).Hash) 'exact comparison evidence'
    foreach ($path in @($one.JsonReport,$two.HtmlReport,$two.VerificationPath)) {
        Confirm-Benchmark ([IO.File]::ReadAllText($path) -notmatch 'first\]-private|second-private|private-output-111') 'no input paths or outputs'
    }
    [IO.File]::WriteAllText($second,'new')
    $third=Measure-MsDefenderWorkload @parameters -InputPath $second,$first -BaselineReport $one.JsonReport
    Confirm-Benchmark ($third.Verification.InputStatus -eq 'Mismatch' -and $third.Verification.Verdict -eq 'Inconclusive') 'same length, changed input'
    Reject-Benchmark { Measure-MsDefenderWorkload @parameters -InputPath $first,$first } 'duplicate'
    Reject-Benchmark { Measure-MsDefenderWorkload @parameters -InputPath $dir } 'file'
    Reject-Benchmark { Measure-MsDefenderWorkload @parameters -InputPath (Join-Path $dir 'missing.txt') } 'file'
    Reject-Benchmark { Measure-MsDefenderWorkload @parameters -InputPath $first -BaselineReport (Join-Path $dir 'missing.json') } 'not found'
    $parameters.Workload={ [IO.File]::AppendAllText($second,'a') }.GetNewClosure()
    Reject-Benchmark { Measure-MsDefenderWorkload @parameters -InputPath $second } 'inputs changed'
    $parameters.Workload={ [IO.File]::AppendAllText($one.JsonReport,' ') }.GetNewClosure()
    Reject-Benchmark { Measure-MsDefenderWorkload @parameters -BaselineReport $one.JsonReport } 'baseline changed'
    $parameters.Workload={ Write-Output 'sample' }
    $redacted=Export-MsDefenderDashboard -ReportPath $one.JsonReport -OutputPath (Join-Path $dir 'redacted.html') -Redact
    Confirm-Benchmark (-not [IO.File]::ReadAllText($redacted.FullName).Contains($inputReport.ReportMetadata.InputSha256)) 'no input hashes after redaction'
    $book=Export-MsDefenderWorkbook -ReportPath $one.JsonReport,$two.JsonReport -OutputPath (Join-Path $dir 'timed.xlsx')
    $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        function Read-Part([string]$Name) {
            $reader=[IO.StreamReader]::new($archive.GetEntry($Name).Open())
            try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        $names=@((Read-Part 'xl/workbook.xml').workbook.sheets.sheet.name)
        Confirm-Benchmark ($names -contains 'TimedRepetitions') 'individual measurements in the workbook'
        $n=[array]::IndexOf($names,'TimedRepetitions')+1
        $rows=(Read-Part "xl/worksheets/sheet$n.xml").worksheet.sheetData.row
        Confirm-Benchmark ($rows.Count -eq 7) 'one row per timed operation'
        $elapsedColumn=($rows[0].c | Where-Object InnerText -eq 'ElapsedMs').r -replace '[0-9]+$',''
        $inputColumn=($rows[0].c | Where-Object InnerText -eq 'Input').r -replace '[0-9]+$',''
        Confirm-Benchmark ($elapsedColumn -and $inputColumn -and $elapsedColumn -ne $inputColumn) 'distinct elapsed time and source columns'
        $times=@($inputReport.WorkloadMeasurement.ElapsedMs)+@($other.WorkloadMeasurement.ElapsedMs)
        # Windows PowerShell can read a non-integral JSON number as Decimal.
        # A Double conversion can discard digits present in both files.
        for ($i=0;$i -lt $times.Count;$i++) {
            $cell=$rows[$i+1].c | Where-Object r -eq ($elapsedColumn+($i+2))
            $source=$rows[$i+1].c | Where-Object r -eq ($inputColumn+($i+2))
            $ordinal=if ($i -lt $inputReport.WorkloadMeasurement.ElapsedMs.Count) {1} else {2}
            Confirm-Benchmark ([int]$source.v -eq $ordinal) "input number for repetition $i"
            $expected=$times[$i]
            $actual=if ($expected -is [decimal]) {
                [decimal]::Parse($cell.v,[Globalization.NumberStyles]::Float,[cultureinfo]::InvariantCulture)
            } else { [double]::Parse($cell.v,[cultureinfo]::InvariantCulture) }
            Confirm-Benchmark (-not $cell.HasAttribute('t') -and $actual -eq $expected) "numeric repetition $i"
        }
    } finally { $archive.Dispose() }
    $review=@{Ticket='Measure-1';Owner='Reviewer';Reason='Confirm linked evidence';ReviewBy=[datetimeoffset]::UtcNow.AddDays(1);OutputPath=$dir}
    $note=New-MsDefenderReview @review -ReportPath $two.JsonReport -BaselineReport $one.JsonReport -Decision Investigate
    $prior=(Read-DefenderReport $note.JsonReport).Reviews[0]
    Confirm-Benchmark ($prior.ReportSha256 -eq (Get-FileHash -LiteralPath $two.JsonReport).Hash -and
        $prior.BaselineSha256 -eq (Get-FileHash -LiteralPath $one.JsonReport).Hash -and $prior.Verification.InputStatus -eq 'Matched') 'input hashes tied to the exact reviewed files'
    $reader=(Get-Command Read-DefenderReport).ScriptBlock
    function Read-DefenderReport([string]$Path) {
        $loaded=& $reader $Path
        [IO.File]::AppendAllText($Path,' ')
        $loaded
    }
    Reject-Benchmark {New-MsDefenderReview @review -ReportPath $two.JsonReport -Decision Investigate} 'changed while reading'
    Write-Host "[PASS] $($checks.Count) matched workload, timing distribution and input integrity checks."
} $OutputRoot
