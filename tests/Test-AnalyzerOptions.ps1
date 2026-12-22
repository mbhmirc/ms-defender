#Requires -Version 5.1
# Synthetic output only. No collection, configuration, tracing or network access.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('option-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Choice([bool]$Pass,[string]$Name) {
    if (!$Pass) {throw "Saved option check failed for $Name"}
    $checks.Add($Name)
}
function Open-Choice([string]$Text) {
    & $module { param($json) ConvertFrom-DefenderReportJson $json 'snapshot' } $Text
}
function Save-Choice([string]$Name,[Collections.IDictionary]$Files) {
    $src=[IO.Directory]::CreateDirectory((Join-Path $dir $Name)).FullName
    foreach ($member in $Files.Keys) {
        $path=Join-Path $src $member
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
        if ($Files[$member] -is [byte[]]) { [IO.File]::WriteAllBytes($path,$Files[$member]) }
        else { [IO.File]::WriteAllText($path,$Files[$member]) }
    }
    Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir ($Name+'-result'))
}
function Select-Flag($Bundle,$Flag) {
    $items=@($Bundle.Options | Where-Object Option -ceq $Flag)
    if ($items.Count -ne 1) {throw "Expected one entry for $Flag"}
    $items[0]
}
$banner='### MDE CommandLine usage information ###'
$log='SystemInfoLogs/MDEClientAnalyzer.txt'
$lines=@(
    '-d'
    'Ignore wording about MDE CommandLine usage information'
    '-k'
    $banner
    '-WDPerfTraceA'
    '-a'
    '-wfpTrace:$false'
    '-NetTraceI'
    '-Cfa'
    '-t'
    '-q'
    '-WDVerboseTraceV'
    '-n:$false'
    '-NetTrace'
    '-GeoRegion'
    'private-region'
    '-Duration:private-value'
    '-MinutesToRun:private-interval'
    '-RemoteRun'
    '-o'
    'private-path'
    '-wfp:$false'
    '### End ###'
    '-c'
)
$files=[ordered]@{
    $log=[Text.UnicodeEncoding]::new($false,$false).GetBytes(($lines -join [Environment]::NewLine))
    'NetTraces/NetStatOutputAtStart.txt'='start'
    'NetTraces/NetStatOutputAtStop.txt'='end'
    'Other/NotNetTrace.etl'=''
    'DLP/NoDlp.txt'='private-observation'
    'MDEClientAnalyzerResult.xml'='<MDEResults><events><event id="2"><category>Connectivity</category><check>Recorded check</check><checkresult>Analysed</checkresult></event></events></MDEResults>'
    'CfaDiags.txt'='one line'
    'CfaTrustChecks.txt'='one line'
    'PerfReport.txt'='no top-level ranks'
    'merged.etl'=''
    'Trace/MPexample.etl'=''
    'WfpState.xml'='<root/>'
}
$example=Save-Choice 'full' $files
$text=[IO.File]::ReadAllText($example.JsonReport)
$report=Open-Choice $text
$b=$report.SupportBundle
Check-Choice ($b.Options.Count -eq 12 -and $b.OptionSchema -ceq 'AnalyzerOptions/1') 'only flags in an exact command section'
Check-Choice ($text -notmatch 'private-' -and [IO.File]::ReadAllText($example.HtmlReport) -notmatch 'private-region|private-path|private-value|private-interval|private-observation') 'no command values'
$source=$b.Files|Where-Object File -ceq $log
Check-Choice ($source.OptionCount -eq 12) 'record count in the source'
foreach ($row in $b.Options) {
    Check-Choice ($row.SourceHash -ceq $source.Sha256 -and $row.SourceFile -ceq $log -and $row.HeaderLine -eq 4) 'option source and section'
    Check-Choice ($row.RelatedCount -eq ($row.Full+$row.Limited+$row.Unavailable)) 'counts cover every match'
}
$a=Select-Flag $b '-a'
Check-Choice ($a.Line -eq 5 -and $a.LastLine -eq 6 -and $a.Mentions -eq 2 -and $a.Disabled -eq 0 -and $a.Request -ceq 'Listed') 'first and last matching lines'
Check-Choice ($a.RelatedCount -eq 2 -and $a.Coverage -ceq 'Partial' -and $a.Unavailable -eq 1) 'combined coverage'
$w=Select-Flag $b '-w'
Check-Choice ($w.Coverage -ceq 'Disabled' -and $w.Disabled -eq 2 -and $w.RelatedCount -eq 0) 'explicit false has no output claim'
$n=Select-Flag $b '-n'
Check-Choice ($n.Coverage -ceq 'Mixed' -and $n.Disabled -eq 1 -and $n.Mentions -eq 2 -and !$n.Members.Count) 'conflicting spellings'
$i=Select-Flag $b '-i'
Check-Choice ($i.RelatedCount -eq 1 -and $i.CompanionCount -eq 2 -and 'Other/NotNetTrace.etl' -notin $i.Members) 'network counters are supporting files'
foreach ($flag in '-t','-q') {
    $o=Select-Flag $b $flag
    Check-Choice ($o.Coverage -ceq 'Supporting only' -and !$o.Members.Count -and $o.Companions[0] -ceq 'DLP/NoDlp.txt') 'DLP absence is not a trace or check'
}
$cfa=Select-Flag $b '-cfa'
Check-Choice ($cfa.RelatedCount -eq 1 -and $cfa.Members[0] -ceq 'CfaDiags.txt' -and
    $cfa.Companions[0] -ceq 'CfaTrustChecks.txt') 'CFA trust results use the diagnostics file'
Check-Choice ((Select-Flag $b '-v').Coverage -ceq 'Unavailable') 'empty trace'
foreach ($flag in '-m','-r') {Check-Choice ((Select-Flag $b $flag).Coverage -ceq 'Context only') 'context'}
foreach ($flag in '-g','-o') {Check-Choice ((Select-Flag $b $flag).Coverage -ceq 'Processed') 'connectivity observation'}
foreach ($edit in @(
    {$s.OptionSchema='unknown'}
    {$s.PSObject.Properties.Remove('OptionSchema')}
    {$s.Options=@($s.Options[1..11])}
    {$one.Option='-t'}
    {$one.Scenario='Other'}
    {$one.SourceFile='fake.txt'}
    {$one.SourceHash='D'*64}
    {$one.HeaderLine=5}
    {$one.Line=1}
    {$one.LastLine=25}
    {$one.Mentions=0}
    {$one.Disabled=3}
    {$one.Request='Disabled'}
    {$one.RelatedCount=4}
    {$one.CompanionCount=1}
    {$one.Members=@($one.Members[0])}
    {$one.Companions=@('unknown')}
    {$one.Members=@($one.Members[1],$one.Members[0])}
    {$one.Evidence='all good'}
    {$one.Coverage='Processed'}
    {$one.Full++}
    {$one.Limited++}
    {$one.Unavailable++}
    {$one | Add-Member NoteProperty Argument 'private-value'}
    {($s.Files|Where-Object File -eq $log).OptionCount=3}
    {($s.Files|Where-Object File -eq $log).Status='Empty'}
    {($s.Files|Where-Object File -eq 'merged.etl').Status='Replayed'}
    {$s.Findings[0].SourceFile='fake.xml'}
    {$s.Findings[0].SourceHash='F'*64}
    {($copy.CABIntelligence.Manifest.Files | Where-Object File -eq $log).Bytes++}
    {($copy.CABIntelligence.Manifest.Files | Where-Object File -eq 'PerfReport.txt').Sha256='F'*64}
)) {
    $copy=Open-Choice $text
    $s=$copy.SupportBundle
    $one=Select-Flag $s '-a'
    . $edit
    $caught=$false
    try { $null=Open-Choice ($copy|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*Analyzer options*' }
    Check-Choice $caught ('altered record '+$edit.ToString())
}
$legacy=Open-Choice $text
$legacy.SupportBundle.PSObject.Properties.Remove('OptionSchema')
foreach ($member in $legacy.SupportBundle.Files) {
    $member.PSObject.Properties.Remove('OptionCount')
    $member.PSObject.Properties.Remove('OptionLineCount')
}
$legacy.SupportBundle.Options=@($legacy.SupportBundle.Options|Select-Object Option,Scenario,Coverage,Evidence,RelatedCount,Members,SourceFile)
$legacyText=$legacy|ConvertTo-Json -Depth 40 -Compress
Check-Choice ((Open-Choice $legacyText).SupportBundle.Options.Count -eq 12) 'old reports still open'
[IO.File]::WriteAllText((Join-Path $OutputRoot 'analyzer-options-old.json'),$legacyText)
$many=[ordered]@{$log=($banner+[Environment]::NewLine+'-l')}
for ($i=0;$i -lt 105;$i++) { $many["Counters/full-$i.blg"]='' }
$entry=Save-Choice 'long' $many
$full=Open-Choice ([IO.File]::ReadAllText($entry.JsonReport))
$one=Select-Flag $full.SupportBundle '-l'
Check-Choice ($one.RelatedCount -eq 105 -and $one.Members.Count -eq 100 -and $one.Unavailable -eq 105) 'sample cap retains all counts'
Copy-Item -LiteralPath $entry.JsonReport -Destination (Join-Path $OutputRoot 'analyzer-options-limit.json') -Force
$short=Save-Choice 'repeat' @{$log=(@($banner,'-r','### End ###',$banner,'-r','-a') -join [Environment]::NewLine)}
$twice=(Open-Choice ([IO.File]::ReadAllText($short.JsonReport))).SupportBundle
Check-Choice ($twice.Options.Count -eq 3 -and $twice.Options[0].HeaderLine -eq 1 -and $twice.Options[1].HeaderLine -eq 4) 'multiple command sections stay separate'
$oldSource=Save-Choice 'malformed' @{$log=([Text.Encoding]::UTF8.GetBytes($banner+[Environment]::NewLine+'-r'+[Environment]::NewLine+('x'*40000))+[byte[]](192,175) -as [byte[]])}
$bad=(Open-Choice ([IO.File]::ReadAllText($oldSource.JsonReport))).SupportBundle
Check-Choice (!$bad.Options.Count -and $bad.Files[0].Status -ceq 'Unreadable or malformed') 'no valid-looking prefix from malformed source'
Copy-Item -LiteralPath $example.JsonReport -Destination (Join-Path $OutputRoot 'analyzer-options.json') -Force
Copy-Item -LiteralPath $example.HtmlReport -Destination (Join-Path $OutputRoot 'analyzer-options.html') -Force
Write-Host "[PASS] $($checks.Count) command log, option and output coverage checks."
