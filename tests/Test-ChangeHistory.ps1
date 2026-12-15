#Requires -Version 5.1
# Generated support exports only. No live event channels or policy writes.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('changes-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Changes([bool]$Pass,[string]$Name) {
    if (!$Pass) {throw "Saved configuration history failed for $Name"}
    $checks.Add($Name)
}
function Open-Changes([string]$Text) {
    & $module { param($json) ConvertFrom-DefenderReportJson $json 'registry field history' } $Text
}
$registry='HKLM\SOFTWARE\Microsoft\Windows Defender\'
$managed='HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\'
$header='2026-03-05T13:03:00+01:00|Microsoft-Windows-Windows Defender|Information|None|Example|5007|change'.Replace('|',[string][char]9)
$old="Old Value: $($registry)DisableRealtimeMonitoring = 0"
$new="New Value: $($registry)DisableRealtimeMonitoring = 1"
$wrong="New Value: $($registry)Exclusions\Paths\D:\WrongEntry = 0"
$current=[Collections.Generic.List[string]]::new()
for ($i=0;$i -lt 505;$i++) { $current.AddRange([string[]]@($header,$old,$new,'************')) }
$file=Join-Path $src 'MPOperationalEvents.txt'
[IO.File]::WriteAllLines($file,$current.ToArray(),[text.encoding]::UTF8)
$backup=Join-Path $src 'MPOperationalEvents.txt.bak'
$extra=[string[]]@(
    $header,"New value: $($managed)Exclusions\paths\D:\Saved = 0",'****',$wrong,
    $header,$old,$header.Substring($header.IndexOf([char]9)+1),$wrong,
    $header,$new,'2026.03.05 01:02:03',$wrong,
    $header,$old,'Event ID: unreadable',$wrong,
    $header,$new,('x'*8300),$wrong,
    '4/3/2026 9:15:00 PM Event ID: 5007',"Old Value: $($registry)Exclusions\Processes\D:\App.exe = 0",
    'Event ID: 1000',$wrong,'************','5007',"New Value: $($registry)Secret\https://private-name.example = private-value",
    '************','Event ID: 5007',"Old Value: $($registry)Exclusions\Extensions\.Demo = 0"
)
[IO.File]::WriteAllLines($backup,$extra,[Text.Encoding]::Unicode)
$dup=[IO.Directory]::CreateDirectory((Join-Path $src 'Duplicate')).FullName
[IO.File]::Copy($file,(Join-Path $dup 'MPOperationalEvents.txt.bak'))
$out=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'main') -IncludeOperationalLog
$text=[IO.File]::ReadAllText($out.JsonReport)
$report=Open-Changes $text
$cab=$report.CABIntelligence
Check-Changes ($text -notmatch 'WrongEntry|private-(name|value)') 'broken boundaries and protected setting names'
$h=$cab.ChangeSources
Check-Changes ($h.Format -ceq 'ChangeSources/1' -and $h.Sources.Count -eq 3) 'current, backup and duplicate'
Check-Changes ($h.Sources[0].Copy -ceq 'Current' -and $h.Sources[0].Lines -eq 2020 -and $h.Sources[0].Attempts -eq 505) 'offset-bearing headers'
$double=@($h.Sources|Where-Object Status -eq 'Duplicate')
Check-Changes ($double.Count -eq 1 -and $double[0].DuplicateOf -eq 1 -and !$double[0].Lines) 'a byte-identical backup is skipped'
Check-Changes ($cab.PolicySummary.ChangeEvents -eq 513 -and $cab.ChangeHistory.Count -eq 1018 -and $h.Events.Count -eq 513) 'all registry fields beyond 1000 and accurate header counts'
Check-Changes ($cab.PolicySummary.ChangeFieldsShown -eq 1018 -and !$cab.PolicySummary.ChangeLimited -and
    $cab.PolicySummary.ChangeWithheld -eq 1) 'summary coverage'
$fields=$cab.ChangeHistory
Check-Changes ($fields[1009].Line -eq 2019 -and $fields[1009].EventLine -eq 2017 -and $fields[1009].EventIndex -eq 505 -and
    $fields[1009].SourceId -eq 1 -and $fields[1009].Timestamp -ceq '2026-03-05T13:03:00+01:00') 'link beyond the earlier cap'
Check-Changes ($fields[1010].Source -ceq 'Policy registry' -and $fields[1010].Copy -ceq 'Backup' -and
    $fields[1010].Setting -ceq 'Exclusions\Paths' -and $fields[1016].Setting -ceq 'Withheld') 'canonical policy and withheld data'
Check-Changes ($h.Events[0].Form -ceq 'Provider' -and $h.Events[0].Fields -eq 2 -and $h.Events[0].Clock -ceq 'Offset' -and
    $h.Events[-3].Clock -ceq 'Ambiguous' -and $h.Events[-2].Clock -ceq 'Absent' -and !$h.Events[-1].Timestamp) 'clock and header types'
Check-Changes (($cab.ExclusionTrail.Rows.ChangeIndex -join ',') -ceq '1011,1016,1018' -and
    ($cab.ExclusionTrail.Rows.Line -join ',') -ceq '2,22,30') 'source line and field index of every backup exclusion'
Check-Changes ($report.SupportBundle.OperationalLog.Changes.Count -eq 510) 'separate detailed index retains only supported provider records'
# Reconcile in both directions. Counts alone would accept these omissions.
$small=[IO.Directory]::CreateDirectory((Join-Path $dir 'two')).FullName
$journal=Join-Path $small 'MPOperationalEvents.txt'
[IO.File]::WriteAllLines($journal,[string[]]@($header,$old,$new,'************',$header,$old,$new))
$sample=Import-MsDefenderSupportBundle -Path $small -OutputPath (Join-Path $dir 'small') -IncludeOperationalLog
$compact=[IO.File]::ReadAllText($sample.JsonReport)
foreach ($mode in 'Field','Event','Remove','Oversize') {
    $shrink=Open-Changes $compact
    $c=$shrink.CABIntelligence
    $o=$c.ChangeSources
    switch ($mode) {
        Field {
            $c.ChangeHistory=@($c.ChangeHistory[0..2])
            $o.Events[1].Fields=1;$o.Sources[0].Ignored++
            $c.PolicySummary.ChangeFieldsShown--
        }
        Event {
            $c.ChangeHistory=@($c.ChangeHistory[0..1])
            $o.Events=@($o.Events[0])
            $o.Sources[0].Attempts--;$o.Sources[0].Ignored+=3
            $c.PolicySummary.ChangeEvents--;$c.PolicySummary.ChangeFieldsShown-=2
        }
        Remove { $c.PSObject.Properties.Remove('ChangeSources') }
        Oversize { $o.Sources[0].Lines+=8000;$o.Sources[0].Ignored+=8000 }
    }
    $caught=$false
    try { $null=Open-Changes ($shrink|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*change source*' }
    Check-Changes $caught ('missing or impossible linked observations '+$mode)
}
[IO.File]::WriteAllLines($journal,[string[]]@(
    $header, "Old Value: $($registry)Exclusions\Paths\D:\ambiguous = part = 0",
    "New Value: $($registry)Exclusions\Paths\D:\without-number = private-data",
    '************', $header, "Old Value: $($registry)Exclusions\Paths\D:\Retained = 0x0"))
$mask=Get-MsDefenderCabIntelligence -ExtractedDirectory $small
Check-Changes ($mask.ChangeHistory.Count -eq 3 -and $mask.PolicySummary.ChangeWithheld -eq 2 -and
    $mask.ExclusionEvidence.Count -eq 1 -and $mask.ExclusionEvidence[0].Value -ceq 'D:\Retained') 'no invented entries from ambiguous assignments'
[IO.File]::WriteAllLines($journal,[string[]](@('5007')*20001))
$cap=Get-MsDefenderCabIntelligence -ExtractedDirectory $small
Check-Changes ($cap.PolicySummary.ChangeLimited -and $cap.ChangeSources.Events.Count -eq 20000 -and
    $cap.ChangeSources.Sources[0].Status -ceq 'Sampled') 'surface the first read limit'
Copy-Item -LiteralPath $sample.JsonReport -Destination (Join-Path $OutputRoot 'change-small.json') -Force
foreach ($edit in @(
    {$o.Format='other'}
    {$o.Sources[0].Sha256='0'*64}
    {$o.Sources[0].Attempts++}
    {$o.Sources[0].Copy='Backup'}
    {$o.Sources[0].Lines=1}
    {$o.Events[0].SourceId=3}
    {$o.Events[0].Fields=1}
    {$o.Events[0].Clock='UTC'}
    {$o.Events[0].Line=2}
    {$o.Events[0].Form='Other'}
    {$o.Events[0].Timestamp='2026-03-05T13:00:00Z'}
    {$o.Events[0]|Add-Member NoteProperty private 'bad'}
    {$f[0].EventIndex=2}
    {$f[0].Line=$f[1].Line}
    {$f[0].EventLine=99}
    {$f[0].Source='Policy registry'}
    {$f[0].Field='New'}
    {$f[0].Setting='OtherSetting'}
    {$f[0].Setting='Secret\https://private'}
    {$f[0].File='other'}
    {$f[0].SourceId=4}
    {$f[0].Copy='Backup'}
    {$f[0].Timestamp='2026-03-05T11:00:00Z'}
    {$f[0]|Add-Member NoteProperty freeText 'private'}
    {$c.PolicySummary.ChangeWithheld=0}
    {$c.PolicySummary.ChangeEvents--}
    {$c.PolicySummary.ChangeFieldsShown--}
    {$c.PolicySummary.ChangeLimited=$true}
    {$c.ChangeHistory=@($f[1..($f.Count-1)])}
)) {
    $clone=Open-Changes $text
    $c=$clone.CABIntelligence
    $o=$c.ChangeSources
    $f=$c.ChangeHistory
    . $edit
    $caught=$false
    try { $null=Open-Changes ($clone|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*change source*' -or $_.Exception.Message -like '*exclusion trail*' }
    Check-Changes $caught ('reject mismatched history '+$edit.ToString())
}
Copy-Item -LiteralPath $out.JsonReport -Destination (Join-Path $OutputRoot 'change-history.json') -Force
Copy-Item -LiteralPath $out.HtmlReport -Destination (Join-Path $OutputRoot 'change-history.html') -Force
Write-Host "[PASS] $($checks.Count) event boundary, backup, linkage and field coverage checks."
