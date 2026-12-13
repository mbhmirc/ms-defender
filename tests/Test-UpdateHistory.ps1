#Requires -Version 5.1
# Synthetic projections only. A later update event is evidence of sequence,
# not a successful retry of the same transaction.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
# The standalone capture loads Diagnostics without the module's benchmark code.
& {
    . (Join-Path $PSScriptRoot '../defender-report-lib.ps1')
    . (Join-Path $PSScriptRoot '../analysis/Diagnostics.ps1')
    $events=@(foreach($i in 1,3){
        [pscustomobject]@{Id=2002;Record=$i;Timestamp="2026-03-05T0$($i):00:00Z";Log='test';Stream='A';Area='Engine';Version='1.0'}
    })
    if ((Get-DefenderUpdateReview $events).Families[0].MedianGapHours -ne 2) {
        throw 'Standalone capture cannot summarize update timing.'
    }
}
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
[void][IO.Directory]::CreateDirectory($OutputRoot)
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Update([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Update history failed for $Test"}
        $checks.Add($Test)
    }
    $origin=[datetimeoffset]::Parse('2026-03-05T00:00:00Z')
    $streams=@{}
    function Read-ExampleUpdate([int]$Id,[int]$Record,[string]$Index='1',[string]$Log='Example.evtx',[string]$Machine='Sample') {
        $event=[pscustomobject]@{
            ProviderName='Microsoft-Windows-Windows Defender';LogName='Microsoft-Windows-Windows Defender/Operational'
            Id=$Id;MachineName=$Machine;RecordId=$Record;TimeCreated=$origin.AddHours($Record).UtcDateTime
            Xml="<Event><EventData>
                <Data Name='Product Version'>4.18.10000.1</Data><Data Name='New Platform Version'>4.18.20000.2</Data>
                <Data Name='Current security intelligence Version'>1.432.$Record.0</Data>
                <Data Name='Previous security intelligence Version'>1.432.0.0</Data>
                <Data Name='Current Engine Version'>1.1.12345.0</Data><Data Name='Previous Engine Version'>1.1.11234.0</Data>
                <Data Name='Loading security intelligence version'>1.429.9.2</Data>
                <Data Name='Cloud protection intelligence Version'>1.435.9.11</Data>
                <Data Name='Update Type Index'>2</Data><Data Name='Security intelligence Type Index'>$Index</Data>
                <Data Name='Cloud protection intelligence Type Index'>3</Data>
                <Data Name='Update Source Index'>7</Data><Data Name='Update State Index'>1</Data>
                <Data Name='Error Code'>0x80240022</Data><Data Name='Error Description'>private error</Data>
                <Data Name='Source Path'>private-source</Data><Data Name='User'>private-login</Data>
                <Data Name='Update Source'>private-label</Data>
            </EventData></Event>"
        }
        $event | Add-Member ScriptMethod ToXml { $this.Xml }
        ConvertFrom-DefenderActivity $event $streams $Log
    }
    $fallback=Read-ExampleUpdate 2004 2
    Confirm-Update ($fallback.Outcome -eq 'Fallback attempted' -and $fallback.Version -eq '1.429.9.2') 'fallback never implies a confirmed rollback'
    $bad=Read-ExampleUpdate 2001 7
    Confirm-Update ($bad.IntelligenceIndex -eq 1 -and $bad.UpdateTypeIndex -eq 2 -and $bad.SourceIndex -eq 7 -and $bad.StateIndex -eq 1) 'language-independent index values'
    $cloud=Read-ExampleUpdate 2010 5
    Confirm-Update ($cloud.Area -eq 'Cloud intelligence' -and $cloud.Version -eq '1.435.9.11' -and $cloud.IntelligenceIndex -eq 3) 'cloud and normal intelligence remain distinct'
    Confirm-Update ((Read-ExampleUpdate 2014 12).Version -eq '4.18.10000.1' -and (Read-ExampleUpdate 2009 11).Version -eq '4.18.20000.2') 'installed platform and target version'
    $events=@(foreach($i in 2000..2014){ Read-ExampleUpdate $i ($i-1999) })
    Confirm-Update ($events.Count -eq 15 -and @($events | Where-Object Area -EQ 'Platform').Count -eq 5) 'full selected range'
    $all=Get-DefenderEventAnalysis $events
    Confirm-Update ($all.UpdateErrors -eq 6 -and $all.Updates.Failures.Count -eq 6 -and $all.Updates.Families.Count -ge 4) 'errors, fallbacks and attempts separated'
    Confirm-Update (($all|ConvertTo-Json -Depth 10) -notmatch 'private-|Source Path|Error Description|Sample') 'no account, source path, free text, or host identity'
    $rows=@(
        Read-ExampleUpdate 2000 12
        Read-ExampleUpdate 2000 1
        Read-ExampleUpdate 2000 5
        $bad
        Read-ExampleUpdate 2000 8 '2'
        Read-ExampleUpdate 2000 9 '1' 'Another.evtx'
        Read-ExampleUpdate 2000 10 '1' 'Example.evtx' 'Different'
        Read-ExampleUpdate 2000 20
        Read-ExampleUpdate 2001 21 '2'
        Read-ExampleUpdate 2010 23
        Read-ExampleUpdate 2012 24
        Read-ExampleUpdate 2011 25
        Read-ExampleUpdate 2014 28
    )
    $limits=@([pscustomobject]@{Log='Example.evtx';Category='Intelligence updates';Limit=4;Returned=4;Rejected=0;Limited=$true})
    $review=Get-DefenderEventAnalysis -Rows $rows -Truncated -Selections $limits
    $u=$review.Updates
    $follow=$u.Failures|Where-Object Record -eq 7
    Confirm-Update ($u.Families.Count -eq 6 -and $u.Failures.Count -eq 3) 'stream, log, update type and cloud boundaries'
    Confirm-Update ($follow.NextRecord -eq 12 -and $follow.GapHours -eq 5 -and $follow.Status -eq 'Later success seen') 'first subsequent same-type success on the same stream'
    Confirm-Update (@($u.Failures|Where-Object Status -eq 'No later success seen').Count -eq 2) 'cloud removal is not a successful update'
    $summary=$u.Families|Where-Object Successes -eq 4
    Confirm-Update ($summary.MedianGapHours -eq 7 -and $summary.LongestGapHours -eq 8 -and $summary.Failures -eq 1 -and
        $summary.LastVersion -eq '1.432.20.0') 'observed event spacing and most recent success'
    Confirm-Update ($review.Selections.Count -eq 1 -and $review.Selections[0].Limited) 'collection family cap retained'
    $dup=Get-DefenderEventAnalysis @($bad,$bad,(Read-ExampleUpdate 2000 9))
    Confirm-Update (@($dup.Updates.Failures|Where-Object Status -eq 'Uncertain order').Count -eq 2) 'duplicate record IDs'
    $reverse=Read-ExampleUpdate 2000 10
    $reverse.Timestamp=$origin.UtcDateTime.ToString('o')
    Confirm-Update ((Get-DefenderEventAnalysis @($bad,$reverse)).Updates.Failures[0].Status -eq 'Uncertain order') 'clock reversal'
    $none=Read-ExampleUpdate 2001 4 'private-label'
    $second=Read-ExampleUpdate 2000 6 ''
    $unknown=Get-DefenderEventAnalysis @($none,$second)
    Confirm-Update ($null -eq $none.IntelligenceIndex -and $null -eq $unknown.Updates.Failures[0].NextRecord) 'unknown index cannot link'
    $nameless=Get-DefenderEventAnalysis @((Read-ExampleUpdate 2001 3 '1' 'test' ''),(Read-ExampleUpdate 2000 5 '1' 'test' ''))
    Confirm-Update ($null -eq $nameless.Updates.Failures[0].NextRecord) 'missing source cannot link'
    $empty=Get-DefenderEventAnalysis @()
    Confirm-Update ($empty.Updates.Families.Count -eq 0 -and $empty.Updates.Failures.Count -eq 0) 'no evidence, no claims'
    $example=[pscustomobject]@{
        ReportMetadata=@{Kind='Support';BundleType='EVTX';Demo=$true;GeneratedAt='2026-03-05 12:00:00'}
        PerformanceImpactTable=@()
        SupportBundle=@{Files=@(@{File='Example.evtx';Status='Truncated';Parser='Event log'});Detections=@();Activity=$review}
    }
    Write-DefenderDashboard -Reports @($example) -OutputPath (Join-Path $Root 'update-history.html') -Force | Out-Null
    Write-Host "[PASS] $($checks.Count) update history, coverage and ordering checks."
} $OutputRoot
