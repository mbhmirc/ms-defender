#Requires -Version 5.1
# Exercise the trace metadata boundary with disposable synthetic records.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
[void][IO.Directory]::CreateDirectory($OutputRoot)
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Check-Trace([bool]$Pass,[string]$Name) {
        if (-not $Pass) {throw "Trace index failed for $Name"}
        $checks.Add($Name)
    }
    $name='Cabinet/WindowsUpdate.20250102.123456.123.1.etl'
    Check-Trace ((Get-AnalyzerScenario $name) -eq 'Windows Update') 'Windows Update traces'
    Check-Trace ((Get-AnalyzerScenario 'DefenderAV/WindowsUpdate.20251021.224455.021.7.etl') -eq 'Windows Update') 'member beats broad parent'
    Check-Trace ((Get-AnalyzerScenario 'tests/OtherWindowsUpdate.20250102.123456.123.1.etl') -ne 'Windows Update') 'lookalike prefix'
    Check-Trace ((Get-AnalyzerScenario 'tests/WindowsUpdate.20250102.123456.123.1.etl.log') -ne 'Windows Update') 'lookalike suffix'
    Check-Trace ((Get-AnalyzerScenario 'tests/unmerged.etl') -ne 'Antivirus performance') 'do not mistake unrelated ETLs for merged.etl'
    Check-Trace ((Get-AnalyzerScenario 'tests/merged.etl') -eq 'Antivirus performance') 'expected antivirus trace'
    $start=[DateTimeOffset]::Parse('2025-01-02T03:04:05.0010001Z').UtcDateTime
    function Sample-Event($Time,$Guid) {
        $event=[pscustomobject]@{TimeCreated=$Time;ProviderId=$Guid;Message='private-token';Freed=0}
        $event|Add-Member -MemberType ScriptMethod -Name Dispose -Value {$this.Freed++}
        $event
    }
    $a=[guid]'00000000-0000-0000-0000-000000000001'
    $b=[guid]'00000000-0000-0000-0000-000000000002'
    $events=@(
        Sample-Event ($start.AddSeconds(3)) $b
        Sample-Event $start $a
        Sample-Event $null $null
        Sample-Event ($start.AddSeconds(1)) $a
        Sample-Event ($start.AddSeconds(7)) ([guid]::NewGuid())
    )
    $reader=[pscustomobject]@{List=$events;Next=0}
    $reader|Add-Member -MemberType ScriptMethod -Name ReadEvent -Value {
        if ($this.Next -lt $this.List.Count) {return $this.List[$this.Next++]}
    }
    $f=[pscustomobject]@{File=$name;Sha256=('1'*64);Scenario=(Get-AnalyzerScenario $name)}
    $row=Read-SupportTraceIndex $reader $f 4
    Check-Trace ($row.Limited -and $row.Sampled -eq 4 -and $row.Limit -eq 4 -and $row.Timed -eq 3) 'probe row excluded'
    Check-Trace ($row.FirstUtc -ceq $start.ToString('o') -and $row.LastUtc -ceq $start.AddSeconds(3).ToString('o') -and $row.SpanMs -eq 3000) 'out-of-order records, lossless bounds'
    Check-Trace ($row.ProviderCount -eq 2 -and $row.MissingProvider -eq 1 -and $row.ProviderSummary -like "$a (2)*") 'missing provider and ranked provider IDs'
    Check-Trace ($row.SourceHash -eq $f.Sha256 -and $row.SourceFile -eq $name) 'member hash'
    Check-Trace (($row|ConvertTo-Json -Compress) -notmatch 'private-token') 'no event bodies'
    Check-Trace (@($events|Where-Object Freed -ne 1).Count -eq 0) 'every record disposed including probe'
    $reader.Next=0
    $reader.List=@(Sample-Event $null $null)
    $f.File='sensor.etl';$f.Scenario='Performance tracing'
    $row2=Read-SupportTraceIndex $reader $f 1
    Check-Trace (-not $row2.Limited -and $row2.Sampled -eq 1 -and $null -eq $row2.SpanMs -and $null -eq $row2.FirstUtc) 'limit exactly, no timestamps'
    $reader.Next=0
    $reader.List=@(Sample-Event $start ([guid]::Empty))
    $unset=Read-SupportTraceIndex $reader $f 5
    Check-Trace ($unset.ProviderCount -eq 0 -and $unset.MissingProvider -eq 1 -and -not $unset.ProviderSummary) 'empty GUID is not a recorded provider'
    $reader.Next=0
    $reader.List=@()
    $empty=Read-SupportTraceIndex $reader $f 5
    Check-Trace ($empty.Sampled -eq 0 -and -not $empty.Limited -and $empty.ProviderCount -eq 0) 'empty'
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{Kind='Support';Demo=$true;BundleType='ZIP';ComputerName='Sample'}
        SupportBundle=[pscustomobject]@{Files=@();TraceIndex=@($row,$row2)}
        PerformanceImpactTable=@()
    }
    $json=Join-Path $Root 'etl-index.json'
    $report|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $json -Encoding UTF8
    Export-MsDefenderDashboard -ReportPath $json -OutputPath (Join-Path $Root 'etl-index.html') -Force|Out-Null
    $public=Join-Path $Root 'etl-index-public.html'
    $rejected=$false
    try { Export-MsDefenderDashboard -ReportPath $json -OutputPath $public -Redact -Force|Out-Null }
    catch { $rejected=$_.Exception.Message -like '*restricted data*' }
    Check-Trace ($rejected -and -not (Test-Path -LiteralPath $public)) 'support trace report cannot be exported as redacted'
    Write-Host "[PASS] $($checks.Count) support trace identification, timing and sample checks."
} $OutputRoot
