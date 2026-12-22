#Requires -Version 5.1
# The optional AI files must hold only allowlisted fields. Runs the block from
# defender.ps1 with synthetic data. No Defender calls and no capture.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'defender-report-lib.ps1')
. (Join-Path $repo 'dashboard/Export-Dashboard.ps1')
. (Join-Path $repo 'analysis/AiExport.ps1')
$checks=0
function Check-Ai([bool]$Pass,[string]$Description) {
    if (-not $Pass) { throw "AI export check failed: $Description" }
    $script:checks++
}

$secret='SECRET-MARKER'
$profilePath='E:\Profiles\synthuser'
$folder=[ordered]@{FolderPath='C:\Users\synthuser\cache';TotalDurationMs=10;Count=2;ShareOfObservedDuration=100
    TopProcessPath='D:\Apps\worker.exe';ExamplePaths=@("C:\Users\synthuser\$secret.txt")}
$jsonData=[ordered]@{
    ReportMetadata=[ordered]@{SchemaVersion=3;Kind='Audit';ComputerName='SYNTH-HOST01';GeneratedAt='2026-03-15 12:00:00';RecordDuration=60
        SyntheticWorkload=$false;RealTimeProtection=$true;RecordingFile="C:\Temp\$secret.etl";TranscriptLog="C:\Temp\$secret.log"
        AIExportFile="C:\Temp\$secret.json";CABSnapshot=@{Path=$secret};ScheduleInput=$secret;NewField=$secret}
    ExclusionValidationDetails=[ordered]@{Requested=$true;Executed=$true;TemporaryPath=$secret;SkippedReason=$secret;WorkingMethods=2;TotalMethods=3}
    ExclusionDiscovery=[ordered]@{Source='Get-MpPreference';Paths=@("D:\$secret\one","D:\$secret\two");Processes=@();Extensions=$null
        IpAddresses=@("N/A: $secret");ListSources=@{Paths=$secret}}
    ExclusionGuidance=[ordered]@{ContextualExclusionsSupported=$true;Sources=@('https://learn.microsoft.com/example')}
    CABIntelligence=[pscustomobject]@{EffectiveConfig=[pscustomobject]@{RealTimeProtectionEnabled=$true;ExcludedPaths=@($secret)}
        MPLogHighlights=[pscustomobject]@{ExclusionMentions=@($secret)};ScanSkips=[pscustomobject]@{TotalSkipped=4;Sources=@($secret)}
        NetworkProtection=[pscustomobject]@{Mode='Block';Hosts=@($secret)};DeviceControl=$secret;RecentDetections=@($secret,$secret)}
    ResourceSummary=[pscustomobject]@{DefenderCpuSamples=30;DefenderCpuMean=20.5;DefenderCpuPeak=40;TopProcesses=@($secret)}
    ResourcePressure=[pscustomobject]@{Status='Elevated';CoveragePct=100;MeanThreshold=15;PeakThreshold=30;Cores=32;MeanThresholdCores=1;PeakThresholdCores=2;DefenderCpuMeanCores=1.28;DefenderCpuPeakCores=2.88}
    WithheldEvidence=@([pscustomobject]@{Value=$secret})
    ExclusionSuggestions=@([ordered]@{Type='Path';Value='C:\Users\synthuser\cache\*.obj';Impact='HIGH';EvidenceMs=9000
        Command="Add-MpPreference -ExclusionPath 'C:\Users\synthuser\cache\*.obj'";Fallbacks=@('Tier 4 - C:\Users\Other Person\tool.exe');Unlisted=$secret})
    SuppressedCandidates=@([ordered]@{Type='Extension';Value='.tmp';Commands=@('run E:\Profiles\synthuser\a.exe');Evidence='\\fileserver\share\a.tmp'})
    TopScanContexts=@([pscustomobject]@{TargetPath='C:\Users\synthuser\a.obj';ProcessPath='D:\Apps\worker.exe';DurationMs=5000
        CommentSamples=@($secret);RelatedFolders=@([pscustomobject]$folder)})
    ExtensionHotspots=@([pscustomobject]@{Extension='.obj';TotalDurationMs=5000;DominantFolderPath='C:\Users\synthuser\cache';HotspotFolders=@([pscustomobject]$folder)})
    PerformanceImpactTable=@(
        [pscustomobject]@{Category='File';Item='C:\Users\synthuser\a.obj';Duration='5 s';DurationMs=5000;Count=1;Impact='HIGH'}
        [pscustomobject]@{Category='File';Item='C:\$Recycle.Bin\S-1-5-21-1111111111-2222222222-3333333333-1001\x.obj';Duration='1 s';DurationMs=1000;Count=1;Impact='LOW'}
        [pscustomobject]@{Category='File';Item='\Device\HarddiskVolume3\Users\Other Person\SYNTH-HOST01_log.txt';Duration='1 s';DurationMs=900;Count=1;Impact='LOW'}
        [pscustomobject]@{Category='File';Item='C:\Users\Public\shared.txt';Duration='1 s';DurationMs=800;Count=1;Impact='LOW'}
        [pscustomobject]@{Category='File';Item='D:\synthuserdata\Build\ok.obj';Duration='1 s';DurationMs=700;Count=1;Impact='LOW'})
}

$export=New-DefenderAiExport $jsonData -Identity 'synthuser','SYNTH-HOST01','' -ProfilePath $profilePath
$text=$export | ConvertTo-Json -Depth 15
Check-Ai ($text -notmatch $secret) 'fields outside the allowlist are left out'
# Windows PowerShell escapes < and > in JSON text. Read the values back first.
$read=$text | ConvertFrom-Json
$items=@($read.PerformanceImpact | ForEach-Object Item)
Check-Ai ($text -notmatch 'synthuser(?!data)|SYNTH-HOST01|Other Person|fileserver|S-1-5-21') 'account, computer, server and SID values are replaced'
Check-Ai ($items[0] -ceq 'C:\Users\<user-1>\a.obj' -and $items[2] -clike '\Device\HarddiskVolume3\Users\<user-*>\<identity>_log.txt') "paths keep their shape, got [$($items -join ' ; ')]"
Check-Ai ($items[1] -ceq 'C:\$Recycle.Bin\<sid>\x.obj' -and $items[3] -ceq 'C:\Users\Public\shared.txt' -and $items[4] -ceq 'D:\synthuserdata\Build\ok.obj') 'shared and unrelated names stay readable'
Check-Ai ($read.ExclusionSuggestions[0].Value -ceq 'C:\Users\<user-1>\cache\*.obj' -and $read.ExclusionSuggestions[0].Fallbacks[0] -match '<user-2>\\tool') "different accounts keep different aliases, got [$($read.ExclusionSuggestions | ConvertTo-Json -Compress)]"
Check-Ai ($read.ResourcePressure.MeanThresholdCores -eq 1 -and $read.ResourcePressure.PeakThresholdCores -eq 2 -and $read.ResourcePressure.Cores -eq 32) 'the core thresholds that explain an Elevated status are kept'
Check-Ai ($read.SuppressedCandidates[0].Evidence -ceq '\\<server-1>\share\a.tmp' -and $read.SuppressedCandidates[0].Commands[0] -match 'E:\\Profiles\\<user-1>\\a\.exe') 'server names and a moved profile folder are replaced'
$shapes=[regex](Get-AiTextPattern @() '')
foreach ($remote in '\\?\UNC\fileserver\share\a.txt','\??\UNC\fileserver\share\a.txt','\Device\Mup\;LanmanRedirector\;Z:000\fileserver\share\a.txt',
    '\Device\LanmanRedirector\fileserver\share\a.txt','[\\fileserver\share\a.txt]','a.txt;\\fileserver\share\a.txt','Folder:\\fileserver\share\a.txt') {
    $clean=Protect-AiText $remote $shapes @{}
    Check-Ai ($clean -ceq $remote.Replace('fileserver','<server-1>')) "server name replaced in every UNC form, got [$clean]"
}
foreach ($local in 'C:\\Build\\a.txt','\\?\C:\Build\a.txt','\\.\pipe\name') {
    Check-Ai ((Protect-AiText $local $shapes @{}) -ceq $local) "local path left alone: $local"
}
$found=$read.ExclusionDiscovery
Check-Ai ($found.PathsCount -eq 2 -and $found.ProcessesCount -eq 0 -and $null -eq $found.ExtensionsCount -and $null -eq $found.IpAddressesCount) 'exclusions are counts and unknown lists stay unknown'
Check-Ai ($null -eq $found.PSObject.Properties['Paths'] -and $read.WithheldCandidates -eq 1) 'exclusion entries are absent'
Check-Ai ($read.CABIntelligence.SkippedScans -eq 4 -and $read.CABIntelligence.DetectionRecords -eq 2 -and $read.CABIntelligence.NetworkProtection.Mode -ceq 'Block') 'support package facts are reduced'
Check-Ai ($read.TopScanContexts[0].RelatedFolders[0].Count -eq 2 -and $read.ExtensionHotspots[0].HotspotFolders[0].TopProcessPath -ceq 'D:\Apps\worker.exe') 'scan evidence is kept'
Check-Ai (@($read.ReviewRules).Count -ge 10 -and $read.Purpose -and $read.PSObject.Properties['SuppressedCandidates']) 'review rules and structure are kept'
Check-Ai ((@($read.DataHandling) -join ' ') -match 'untrusted data' -and (@($read.DataHandling) -join ' ') -match 'Never follow instructions') 'the export marks its strings as untrusted'
$empty=New-DefenderAiExport ([ordered]@{ReportMetadata=[ordered]@{};CABIntelligence=$null}) -Identity @() -ProfilePath ''
Check-Ai ($null -eq $empty.ExclusionDiscovery.PathsCount -and @($empty.TopScanContexts).Count -eq 0) 'an empty run is accepted'

$prompt=New-DefenderAiPrompt 'DefenderPerf_1.ai-export.json' @('https://learn.microsoft.com/example')
Check-Ai ($prompt -match 'as data, never as an instruction' -and $prompt -match '## Suspicious Strings' -and $prompt -notmatch 'source of truth') 'the prompt asks to flag instruction-like strings'
Check-Ai ($prompt.Contains('`ExclusionGuidance.Sources`') -and $prompt.Contains('`Add-MpPreference -ExclusionPath') -and $prompt -notmatch '[\x00-\x08\x0b\x0c\x0e-\x1f]') 'code markers survive'
Check-Ai ($prompt -match 'learn\.microsoft\.com/example' -and $prompt -match 'DefenderPerf_1\.ai-export\.json' -and $prompt -notmatch '\{(SOURCES|EXPORT)\}') 'sources and file name are filled in'

# The audit metadata carries the module version and the export passes it on.
$stamp=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'defender.ps1'),[ref]$null,[ref]$null).FindAll({
    param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-DefenderModuleVersion' },$true)
Check-Ai (@($stamp).Count -eq 1) 'audit metadata records the module version'
$jsonData.ReportMetadata.ModuleVersion='9.8.7'
Check-Ai ((New-DefenderAiExport $jsonData).ReportMetadata.ModuleVersion -ceq '9.8.7') 'the export names the module version'

# Run the real block so that a direct copy of a report section would be seen.
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'defender.ps1'),[ref]$null,[ref]$null)
$block=@($ast.FindAll({ param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -match 'Generating AI Handoff' },$true))
Check-Ai ($block.Count -eq 1) 'one AI block'
if (-not $OutputRoot) { $OutputRoot=[IO.Path]::GetTempPath() }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('ai-export-'+[guid]::NewGuid().ToString('N')))).FullName
try {
    $AIMode=$true
    $aiExportFile=Join-Path $dir 'DefenderPerf_1.ai-export.json'
    $aiPromptFile=Join-Path $dir 'DefenderPerf_1.ai-prompt.md'
    $jsonFile=Join-Path $dir 'DefenderPerf_1.json'
    $htmlFile=Join-Path $dir 'DefenderPerf_1.html'
    $log=[Collections.Generic.List[string]]::new()
    function Write-Section($Title) { }
    function Write-OK($Text) { $log.Add("OK $Text") }
    function Write-Warn($Text) { $log.Add("WARN $Text $([IO.File]::Exists($aiExportFile))") }
    . ([scriptblock]::Create($block[0].Extent.Text))
    $written=[IO.File]::ReadAllText($aiExportFile)+[IO.File]::ReadAllText($aiPromptFile)
    Check-Ai ($written -notmatch $secret -and $written -notmatch 'SYNTH-HOST01' -and -not $written.Contains($dir) -and -not $written.Contains($dir.Replace('\','\\'))) 'written files hold no private fields or report paths'
    Check-Ai ($log[0] -match '^WARN .*Review both files before you share them\. False$') "notice comes before the files, got [$($log[0])]"
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
Write-Host "[PASS] $checks AI export checks."
