#Requires -Version 5.1
# Synthetic records only. Never downloads a test file or records the endpoint.
[CmdletBinding()]
param([string]$OutputRoot)
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$dir=[IO.Directory]::CreateDirectory($OutputRoot)
& (Get-Module MSDefender) {
    param($dir)
    $checks=[Collections.Generic.List[string]]::new()
    function Check([bool]$Test,[string]$Name) {
        if (-not $Test) { throw "Evidence check failed for $Name" }
        $checks.Add($Name)
    }
    $leaf='DefenderWorkload_'+('e'*32)
    $path="C:\Temp\$leaf\project\obj\generated.txt"
    $receipt=[pscustomobject]@{Mode='Mixed';Leaf=$leaf;Files=@($path);StartMs=1500L;EndMs=4000L;Children=7;Bytes=1024L;NativeHelper=$true;CleanupVerified=$true}
    $scan=@{TargetPath=$path.ToUpperInvariant();StartUnixMs=1800L;ProcessImage='builder.exe';DurationMs=1.5;SkipReason='Not skipped';ScanType='RealTimeScan'}
    $bad=@(
        @{TargetPath=$path;StartUnixMs=1499L},
        @{TargetPath=$path;StartUnixMs=3000L},
        @{TargetPath=$path;StartUnixMs=4000L},
        @{TargetPath=$path;StartUnixMs=1600L;SkipReason='Excluded'},
        @{TargetPath=$path;StartUnixMs=1600L;ScanType='Skipped'},
        @{TargetPath=$path;StartUnixMs=$null},
        @{TargetPath=$path+'.other';StartUnixMs=1600L},
        @{TargetPath='D:\Temp\generated.txt';StartUnixMs=1600L;ProcessImage='builder.exe'}
    )
    $proof=Get-LoadEvidence $receipt ($bad+@($scan)) 1000 2
    Check ($proof.MatchedCount -eq 1 -and $proof.Matches[0].Rank -eq 9) 'one file matched'
    Check ($proof.OverlapMs -eq 1500 -and $proof.Matches[0].OffsetMs -eq 800) 'overlap and offset'
    foreach ($row in $bad) { Check ((Get-LoadEvidence $receipt @($row) 1000 2).Verdict -eq 'Inconclusive') 'unrelated scan' }
    Check ((Get-LoadEvidence $receipt @($scan) 5000 2).MatchedCount -eq 0) 'no overlap'
    Check ((Get-LoadEvidence $receipt @() 1000 2).MatchedCount -eq 0) 'empty trace'
    $why=$proof.Rejected
    Check ($why.OtherTarget -eq 2 -and $why.OutsideWindow -eq 3 -and $why.MissingTime -eq 1 -and $why.Skipped -eq 2) 'why rejected'
    $receipt | Add-Member NoteProperty CustomScan $true
    $control=Get-LoadEvidence $receipt @($bad[0]) 1000 2
    Check ($control.CustomScan -and $control.Verdict -eq 'Inconclusive') 'custom scan alone cannot prove attribution'
    $receipt.CleanupVerified=$false
    $blocked=$false
    try { Get-LoadEvidence $receipt @($scan) 1000 2 | Out-Null } catch { $blocked=$true }
    Check $blocked 'cleanup required'

    $guarded=$false
    try { & (Join-Path $PSScriptRoot 'Test-Detection.ps1') -ScanIfPresent }
    catch { $guarded=$_.Exception.Message -like '*requires explicit -Eicar*' }
    Check $guarded 'no live test without opt-in'
    $since=[datetimeoffset]::new(2026,1,1,0,0,0,[timespan]::Zero)
    $id='d73309eb-52d9-4ed1-b915-8599bcc9eb4f'
    $file='C:\Private\demo\eicar.com.txt'
    function Sample([int]$EventId,[int]$Record,[string]$Action='2',[string]$Code='0x00000000',[string]$DetectionId=$id) {
        $row=[pscustomobject]@{
            ProviderName='Microsoft-Windows-Windows Defender';Id=$EventId;RecordId=$Record
            TimeCreated=$since.AddSeconds($Record).UtcDateTime
            Xml="<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>
                <Data Name='Threat Name'>Virus:DOS/EICAR_Test_File</Data>
                <Data Name='Detection ID'>{$DetectionId}</Data>
                <Data Name='Action ID'>$Action</Data><Data Name='Error Code'>$Code</Data>
                <Data Name='Path'>file:_$file</Data><Data Name='User'>do-not-copy</Data>
                </EventData></Event>"
        }
        $row | Add-Member ScriptMethod ToXml { $this.Xml }
        $row
    }
    $a=Sample 1116 7
    $b=Sample 1117 8
    $one=ConvertFrom-DefenderDetection $a $file
    $two=ConvertFrom-DefenderDetection $b $file
    Check ($one.DetectionId -eq $id -and $one.Outcome -eq 'Detected') 'event XML projection'
    Check ((Get-DefenderTestResult @($two,$one) 5 $since).Verdict -eq 'Detection and response') 'newest-first log'
    Check ((Get-DefenderTestResult @($one,$two) 7 $since).Verdict -eq 'No matching detection') 'record watermark'
    Check ((Get-DefenderTestResult @($one,$two) 5 $since.AddSeconds(8)).Verdict -eq 'No matching detection') 'time watermark'
    Check ((Get-DefenderTestResult @($one) 5 $since).Verdict -eq 'Detection only') 'no action'
    Check ((Get-DefenderTestResult @() 5 $since).Verdict -eq 'No matching detection') 'no records'
    Check ($null -eq (ConvertFrom-DefenderDetection $a ($file+'.tmp'))) 'exact resource'
    $a.ProviderName='Sample provider'
    Check ($null -eq (ConvertFrom-DefenderDetection $a)) 'unrelated channel'
    $empty=ConvertFrom-DefenderDetection (Sample 1117 8 '2' '0' ([guid]::Empty.ToString()))
    Check ((Get-DefenderTestResult @($one,$empty) 5 $since).Verdict -eq 'Detection only') 'empty ID'
    $badXml=Sample 1117 8
    $badXml.Xml=$badXml.Xml.Replace('</EventData>',"<Data Name='ActionID'>6</Data></EventData>")
    $duplicate=$false
    try { ConvertFrom-DefenderDetection $badXml | Out-Null } catch { $duplicate=$_.Exception.Message -like '*Duplicate detection field*' }
    Check $duplicate 'ambiguous event fields'
    $other=ConvertFrom-DefenderDetection (Sample 1117 8 '2' '0' ([guid]::NewGuid().ToString()))
    Check ((Get-DefenderTestResult @($one,$other) 5 $since).Verdict -eq 'Detection only') 'different detection'
    $early=ConvertFrom-DefenderDetection (Sample 1117 6)
    Check ((Get-DefenderTestResult @($one,$early) 5 $since).Verdict -eq 'Detection only') 'earlier response'
    foreach ($value in '6','9','11') {
        $allow=ConvertFrom-DefenderDetection (Sample 1117 8 $value)
        Check ((Get-DefenderTestResult @($one,$allow) 5 $since).Verdict -eq 'No remediation') 'non-remediating response'
    }
    foreach ($value in 1118,1119) {
        $failed=ConvertFrom-DefenderDetection (Sample $value 9)
        Check ((Get-DefenderTestResult @($one,$two,$failed) 5 $since).Verdict -eq 'Action error') 'later failure'
    }
    Check ((ConvertFrom-DefenderDetection (Sample 1117 8 '2' '0x80500001')).Outcome -eq 'Action error') 'nonzero error code'
    Check ((ConvertFrom-DefenderDetection (Sample 1117 8 '2' '')).Outcome -eq 'Action unconfirmed') 'missing result code'
    Check ((ConvertFrom-DefenderDetection (Sample 1117 8 '200')).Outcome -eq 'Action unconfirmed') 'unknown action'
    Check ((@($one,$two) | ConvertTo-Json) -notmatch 'Private|do-not-copy') 'no raw account or resource'
    $report=[pscustomobject]@{
        ReportMetadata=@{Kind='Diagnostics';ComputerName='Example';GeneratedAt='2026-01-01';Demo=$true}
        PerformanceImpactTable=@()
        Endpoint=@{Detailed=$true;Detections=@($one,$two,$allow);Status=@{AMRunningMode='Normal'}}
    }
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $dir 'detection.html') -Force | Out-Null
    $report=[pscustomobject]@{
        ReportMetadata=@{Kind='Support';BundleType='ZIP';GeneratedAt='2026-01-01';Demo=$true}
        PerformanceImpactTable=@();SupportBundle=@{Files=@();Detections=@($one,$two)}
    }
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $dir 'event-zip.html') -Force | Out-Null
    $report=[pscustomobject]@{
        ReportMetadata=@{ComputerName='Example';GeneratedAt='2026-01-01';Demo=$true;SyntheticWorkload=$true}
        PerformanceImpactTable=@(@{Category='File';Item=$path;DurationMs=1.5;Count=1})
        LoadEvidence=$proof
    }
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $dir 'generated.html') -Force | Out-Null
    $report.LoadEvidence=$control
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $dir 'unmatched.html') -Force | Out-Null
    Write-Host "[PASS] $($checks.Count) generator attribution and Defender detection checks."
} $dir.FullName
