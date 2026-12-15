#Requires -Version 5.1
# Synthetic files only. No live exclusions or system channels are read.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('exclusion-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Trail([bool]$Pass,[string]$Name) {
    if (!$Pass) {throw "Saved exclusion evidence failed for $Name"}
    $checks.Add($Name)
}
function Open-Trail([string]$Text) {
    & $module { param($json) ConvertFrom-DefenderReportJson $json 'exclusion sources' } $Text
}
$example=@'
{
  "settings":[
    {"settingName":"Paths","key":"Exclusions","configuredBy":"Origin_Manager","org":"Origin_Manager",
       "val":["D:\\Sample",{"path":"D:\\Second","configuredBy":"Origin_Entry"},"D:\\SAMPLE"],
       "pol":[{"org":"Origin_MDM","val":["D:\\private-unlisted","D:\\Sample",{"value":"D:\\second"}]},
              {"org":"Origin_Store","val":[{"path":"D:\\Sample"},"d:\\sample",{"path":"D:\\Second","name":"D:\\different"}]}]},
    {"settingName":"ExcludedExtensions","val":["TXT"],"pol":[{"org":"Origin_Two","val":[".txt","csv"]}]},
    {"settingName":"ExcludedProcesses","val":[]},
    {"settingName":"ExcludedProcesses","val":[{"value":["private-array"]}]},
    {"settingName":"ExcludedIpAddresses","val":[]},
    {"settingName":"AttackSurfaceReductionOnlyExclusions","val":["D:\\Example"],"pol":[{"org":"Origin_Third","val":["D:\\Example"]}]},
    {"settingName":"ExclusionProcess","val":[],"pol":[{"org":"Origin_Unmatched","val":["D:\\Sample"]}]}
  ]
}
'@
[IO.File]::WriteAllText((Join-Path $src 'MPSupportEffectiveConfig.json'),$example)
$reg=@'
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths]
"D:\\Sample"=dword:00000000
"D:\\NotActive"=dword:00000001
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths
 D:\Sample      REG_DWORD    0x0
 D:\Sample      REG_DWORD    0x0
 D:\Gone        REG_DWORD    0x0
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions
 .TXT  REG_DWORD 0
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\IpAddresses
 192.0.2.1 REG_DWORD 0
'@
[IO.File]::WriteAllText((Join-Path $src 'MPRegistry.txt'),$reg)
[IO.File]::WriteAllLines((Join-Path $src 'MPLog-a.log'),[string[]]@(
    '2026-03-05T12:00:00Z PathExclusion: D:\Sample','','ProcessExclusion: D:\tool.exe',
    'ExtensionExclusion: txt','PathExclusion: D:\Sample'))
$events=@'
********************
4/3/2026 9:15:00 PM Event ID: 5007
Old Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\D:\Gone = 0
New Value: HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths\D:\Sample = 0
Event ID: 1000
New Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\D:\WrongId = 0
2026-03-05T13:03:00Z Event ID: 1000 Something 5007
Old Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\D:\WrongText = 0
2026-03-05T13:04:00Z|Microsoft-Windows-Windows Defender|Information|None|Example|5007|change
Old Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions\.TXT = 0
2026-03-05T13:05:00Z|Other Provider|Information|None|Example|5007|change
Old Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\D:\WrongProvider = 0
'@
[IO.File]::WriteAllText((Join-Path $src 'MPOperationalEvents.txt'),$events.Replace('|',[string][char]9))
$out=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'reports')
$text=[IO.File]::ReadAllText($out.JsonReport)
$report=Open-Trail $text
$cab=$report.CABIntelligence
Check-Trail ($text -notmatch 'private-|WrongId|WrongProvider|WrongText|NotActive') 'unlisted policy entries, unreadable items and unrelated events omitted'
$entries=$cab.ExclusionEvidence
$trail=$cab.ExclusionTrail
Check-Trail ($trail.Format -ceq 'ExclusionTrail/1' -and !$trail.Limited -and $entries.Count -eq 7) 'seven entries from the existing sources'
Check-Trail ($trail.Rows.Count -eq 24 -and $cab.PolicySummary.ChangeEvents -eq 2 -and $cab.ChangeHistory.Count -eq 3) 'preserve occurrences, validate event boundaries'
$rows=@($trail.Rows | Where-Object Kind -eq 'Policy overlap')
Check-Trail ($rows.Count -eq 6 -and $trail.PolicyItems -eq 10 -and $trail.PolicyUnmatched -eq 3 -and $trail.PolicyUnreadable -eq 1) 'account for policy slots within each list'
Check-Trail (($rows.ItemIndex -join ',') -ceq '2,3,1,2,1,1' -and ($rows.PolicyIndex -join ',') -ceq '1,1,2,2,1,1') 'stable item and policy positions'
Check-Trail ($entries[$rows[-1].EntryIndex-1].Type -eq 'ASR only' -and $entries[$rows[4].EntryIndex-1].Value -eq '.txt') 'ASR separate and extension normalized'
$sample=@($entries|Where-Object Value -eq 'D:\Sample')[0]
$second=@($entries|Where-Object Value -eq 'D:\Second')[0]
Check-Trail ($sample.Assessment -eq 'Multiple stores' -and !$sample.EntryConfiguredBy -and $sample.ListConfiguredBy -eq 'Origin_Manager') 'store overlap does not assign a policy owner'
Check-Trail ($second.EntryConfiguredBy -eq 'Origin_Entry' -and $second.Sources -notmatch 'Origin_MDM') 'entry label is independent of policy overlap'
Check-Trail (($entries|Where-Object Value -eq 'D:\tool.exe').Effective -eq 'Unknown') 'another incomplete process scope rules out a claim of absence'
Check-Trail (($entries|Where-Object Value -eq '192.0.2.1').Effective -eq 'Not observed') 'an observed complete empty IP list is distinct from an absent list'
$files=@{}
foreach ($f in $cab.Manifest.Files) { $files[$f.File]=$f.Sha256 }
foreach ($row in $trail.Rows) {
    Check-Trail ($row.SourceHash -ceq $files[$row.SourceFile] -and $row.Type -ceq $entries[$row.EntryIndex-1].Type) 'every observation has a member digest and the correct entry type'
}
$matched=@($trail.Rows|Where-Object {$entries[$_.EntryIndex-1].Value -eq 'D:\Sample'})
Check-Trail ($matched.Count -eq 11) 'repeated setting and policy rows do not form a cross product'
Check-Trail ((($matched|Where-Object Kind -eq 'Registry value').Line -join ',') -eq '2,5,6') 'all registry line positions including repeats'
Check-Trail ((($matched|Where-Object Kind -eq 'MPLog mention').Line -join ',') -eq '1,5') 'original MPLog lines including blanks'
Check-Trail ((($trail.Rows|Where-Object Kind -like '5007 *').Line -join ',') -eq '3,4,10') 'only recognised change fields'
foreach ($edit in @(
    {$o.Rows[0].SourceHash='0'*64}
    {$o.Rows[0].SourceFile='other'}
    {$o.Rows[0].EntryIndex=0}
    {$o.Rows[0].Type='Extensions'}
    {$o.Rows[0].Line=1}
    {$o.Rows[0].ItemIndex=0}
    {$o.Rows[0].SettingIndex=2}
    {$o.Rows[0]|Add-Member NoteProperty extra 'ignored'}
    {$o.Rows[1].ItemIndex=$o.Rows[0].ItemIndex}
    {($o.Rows|Where-Object Kind -eq 'Policy overlap')[0].PolicyIndex=9}
    {($o.Rows|Where-Object Kind -eq 'Registry value')[0].Store='Other'}
    {($o.Rows|Where-Object Kind -eq 'MPLog mention')[0].Line=-1}
    {($o.Rows|Where-Object Kind -eq '5007 old')[0].Line=0}
    {($o.Rows|Where-Object Kind -eq '5007 old')[0].ChangeIndex=2}
    {$o.PolicyUnmatched++}
    {$o.Observations--}
    {$o.EntryCount++}
    {$o.Rows[0].ChangeIndex=1}
    {$o.Rows[0].ItemIndex=5}
    {$o.Rows[0].Kind='Policy overlap'}
    {$o.PolicyItems=0}
    {$o.PolicyUnreadable=-1}
    {$o.Limited=$true}
    {$o.Rows=@($o.Rows[1..($o.Rows.Count-1)])}
    {$clone.CABIntelligence.ExclusionEvidence[$o.Rows[0].EntryIndex-1].Effective='Unknown'}
    {$clone.SupportBundle.Files[0].Sha256='0'*64}
)) {
    $clone=ConvertFrom-Json -InputObject $text
    $o=$clone.CABIntelligence.ExclusionTrail
    . $edit
    $caught=$false
    try { $null=Open-Trail ($clone|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*exclusion trail*' -or $_.Exception.Message -like '*setting origin*' }
    Check-Trail $caught ('reject mismatched source '+$edit.ToString())
}
$null=Export-MsDefenderWorkbook -ReportPath $out.JsonReport -OutputPath (Join-Path $dir 'exclusion-trail.xlsx')
Copy-Item -LiteralPath (Join-Path $dir 'exclusion-trail.xlsx') -Destination $OutputRoot -Force
Copy-Item -LiteralPath $out.HtmlReport -Destination (Join-Path $OutputRoot 'exclusion-trail.html') -Force
Copy-Item -LiteralPath $out.JsonReport -Destination (Join-Path $OutputRoot 'exclusion-trail.json') -Force
Write-Host "[PASS] $($checks.Count) exclusion membership, source and event checks."
