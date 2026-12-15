#Requires -Version 5.1
# Compare independently saved observations. No device or registry access.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'configuration')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Confirm-Difference([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Configuration comparison failed for $Name"}
    $checks.Add($Name)
}
function Save-Example([bool]$New,[string]$Label) {
    $labelSource=if ($New) {'Policy'} else {'Local'}
    $file=if ($New) {'nested/new.json'} else {'old.json'}
    function Sample-Setting($Name,$Value,$From='Local',$Key='test',$Csp='Test') {
        [pscustomobject]@{Setting=$Name;Value=$Value;Source=$From;Key=$Key;CSP=$Csp;File=$file;SourceHash="digest-$Label"}
    }
    $settings=@(
        Sample-Setting 'Unchanged' $true
        Sample-Setting 'Move' 0 $labelSource
        Sample-Setting 'Both' $New $labelSource
        Sample-Setting 'Counter' ([int]$New)
        Sample-Setting 'Sensitive' 'Value omitted'
        Sample-Setting 'Collection' '12 items'
        Sample-Setting 'UnknownAtFirst' $(if ($New) {2} else {'Unavailable'})
        Sample-Setting 'Typed' $(if ($New) {'0'} else {0})
        Sample-Setting 'Conflict' 1
        Sample-Setting 'Conflict' $(if ($New) {2} else {1})
        Sample-Setting 'Alias|key' $true 'Local' 'name'
        Sample-Setting 'Alias' $New 'Local' 'key|name'
        Sample-Setting 'WithoutSource' 1 $(if ($New) {'Local'} else {'Unknown'})
        if ($New) { Sample-Setting 'Additional' 3 } else { Sample-Setting 'Older' 2 }
    )
    if ($New) { [array]::Reverse($settings) }
    $example=[pscustomobject]@{
        ReportMetadata=@{Kind='Diagnostics';Demo=$true;ComputerName=$Label;GeneratedAt='2026-03-05 10:11:12'}
        PerformanceImpactTable=@()
        ExclusionDiscovery=if ($New) {
            @{Source='Get-MpPreference';Paths=@();Extensions=@('EXAMPLE');IpAddresses=$null}
        } else {
            @{Source='Get-MpPreference';Paths=@('C:\Observed');Processes=@('C:\Tools\unreported.exe');Extensions=@();IpAddresses=@('192.0.2.1')}
        }
        Endpoint=@{
            Detailed=$true;Preferences=@{EnableNetworkProtection=([int]$New);DisableBehaviorMonitoring=$false
                ProjectPath=if ($New) {'C:\u0026\R&D''s <project>'} else {'C:\u0026\project'}}
            Status=@{AMRunningMode='Normal';AntivirusSignatureVersion="1.0.$([int]$New)";QuickScanAge=([int]$New)}
            ASR=@(@{RuleId='Example rule';Action=$(if ($New){'Block'}else{'Audit'})})
            ASRReview=@{
                ExceptionState=if ($New) {'Length mismatch'} else {'Aligned'}
                RuleExceptions=@(if (-not $New) {@{RuleId='Example rule';Value='C:\Tools\sample.exe'}})
            }
            ControlledFolders=@(if($New){@{Kind='ProtectedFolders';Value='C:\Build'}})
            ASRExceptions=@('C:\Tools\overall')
        }
        CABIntelligence=@{
            Settings=$settings
            Manifest=@{Files=@(@{File=$file;Sha256="digest-$Label"})}
            ExclusionEvidence=@(
                @{Type='Paths';Value='C:\Example';Effective='Listed';ListConfiguredBy=$labelSource;RegistryStores='Policy registry'}
                @{Type='Paths';Value="C:\old\$Label";Effective='Unknown';Assessment='Historical only'}
            )
            MitigationPolicy=@{SourceHash="digest-$Label";Settings=@(@{Scope='System';Application=$null;Mitigation='DEP';Setting='Enable';Value=$New})}
        }
    }
    if (-not $New) { $example.ReportMetadata.DuplicateStartWarnings=1 }
    $out=Join-Path $dir "$Label.json"
    $example | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $out -Encoding UTF8
    $out
}
$before=Save-Example $false 'ALPHA'
$after=Save-Example $true 'BRAVO'
$runDir=[IO.Directory]::CreateDirectory((Join-Path $dir ([guid]::NewGuid().ToString('N')))).FullName
& (Join-Path $PSScriptRoot '../defender-compare.ps1') -BaselineReport $before -CurrentReport $after -OutputPath $runDir -NoOpenReport 6>$null
$path=(Get-ChildItem -LiteralPath $runDir -Filter '*.json').FullName
$comparison=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json
Confirm-Difference ($null -ne $comparison.PSObject.Properties['ConfigurationReview']) 'structured comparison'
Confirm-Difference (($comparison.Summary.ComparisonWarnings -join ', ') -match 'Baseline.*duplicate start') 'reader warnings on the baseline'
$review=$comparison.ConfigurationReview
$changes=$review.Changes
$discovery=$comparison.ExclusionDiscoveryChanges
Confirm-Difference ($discovery.Processes.Removed.Count -eq 0 -and $discovery.Processes.Coverage -eq 'Baseline only') 'missing process list is not a removal'
Confirm-Difference ($discovery.IpAddresses.Removed.Count -eq 0 -and $discovery.IpAddresses.Coverage -eq 'Baseline only') 'null list is not a removal'
Confirm-Difference ($discovery.Paths.Coverage -eq 'Both' -and $discovery.Paths.Removed[0] -eq 'C:\Observed' -and
    $discovery.Extensions.Added[0] -ceq '.example' -and $comparison.Summary.AddedDiscoveredItems -eq 1 -and $comparison.Summary.RemovedDiscoveredItems -eq 1) 'explicit empty lists compare'
Confirm-Difference (($review.Coverage|Where-Object Area -eq 'Rule exceptions').Status -eq 'Baseline only' -and
    @($changes|Where-Object Area -eq 'Rule exceptions').Count -eq 0) 'length mismatch is not absence'
function Change-For([string]$Setting) {
    $matches=@($changes | Where-Object { $_.Setting -eq $Setting })
    if ($matches.Count -ne 1) {throw "Expected one difference for $Setting"}
    $matches[0]
}
Confirm-Difference ($comparison.Summary.ConfigurationDifferences -eq $changes.Count -and $comparison.Summary.CABFieldChanges -eq 0) 'file names and hashes are not configuration'
Confirm-Difference (@($changes | Where-Object Setting -in 'Unchanged','Sensitive','Collection','Alias|key','QuickScanAge').Count -eq 0) 'order, redacted values, collection counts, key boundaries and age'
Confirm-Difference ((Change-For 'ProjectPath').Current -ceq '"C:\\u0026\\R&D''s <project>"') 'literal escape sequences and punctuation match the browser'
Confirm-Difference ((Change-For 'Move').State -eq 'Source label changed' -and (Change-For 'Move').CurrentSource -eq 'Policy') 'reported list source'
Confirm-Difference ((Change-For 'Both').State -eq 'Value and source changed') 'value and source'
Confirm-Difference ((Change-For 'Counter').Baseline -ceq '0' -and (Change-For 'Counter').Current -ceq '1') 'zero and one'
Confirm-Difference ((Change-For 'Typed').Current -ceq '"0"' -and (Change-For 'Typed').State -eq 'Value changed') 'string and numeric zero'
Confirm-Difference ((Change-For 'WithoutSource').State -eq 'Source coverage changed') 'a source became visible'
Confirm-Difference ((Change-For 'UnknownAtFirst').State -eq 'Value coverage changed') 'unavailable value'
Confirm-Difference ((Change-For 'Conflict').State -eq 'Conflicting observations' -and (Change-For 'Conflict').Current -eq '1 / 2') 'retain multiple values'
Confirm-Difference ((Change-For 'Alias').State -eq 'Value changed' -and (Change-For 'Alias').Key -eq 'key|name / Test') 'typed setting identity'
Confirm-Difference ((Change-For 'Older').State -eq 'Baseline only' -and (Change-For 'Additional').State -eq 'Current only') 'presence is separate'
Confirm-Difference ((Change-For 'EnableNetworkProtection').Area -eq 'Preferences' -and (Change-For 'Example rule').Area -eq 'ASR') 'preferences and rule assignment'
Confirm-Difference ($null -eq (Change-For 'Example rule').BaselineSource -and $null -eq (Change-For 'Example rule').CurrentSource) 'no invented source object on either side'
Confirm-Difference ((Change-For 'AntivirusSignatureVersion').Area -eq 'Runtime') 'runtime identity'
Confirm-Difference ((Change-For 'C:\Build').Area -eq 'Controlled folders') 'empty but collected versus missing'
$origin=Change-For 'C:\Example'
Confirm-Difference ($origin.BaselineSource -match 'List.*Local' -and $origin.CurrentSource -match 'List.*Policy' -and $origin.CurrentSource -notmatch 'Entry' -and
    $origin.State -eq 'Source label changed') 'exclusion evidence retains scope'
Confirm-Difference (@($changes|Where-Object Area -eq 'Exploit protection').Count -eq 1) 'mitigation value without file noise'
$effective=$review.Coverage | Where-Object Area -eq 'CAB settings'
Confirm-Difference ($effective.Baseline -eq 13 -and $effective.Current -eq 13 -and $effective.Unresolved -eq 4 -and $effective.Shared -eq 12) 'coverage of distinct identities, conflicts and withheld observations'
Confirm-Difference (($review|ConvertTo-Json -Depth 12) -notmatch 'digest-|C:\\\\old|new.json|old.json') 'no unrelated history or hash churn'
$pair=@($before,$after|ForEach-Object {Get-Content -LiteralPath $_ -Raw -Encoding UTF8|ConvertFrom-Json})
& (Get-Module MSDefender) {
    param($left,$right)
    $unchanged=Get-DefenderConfigurationReview $left $left
    if ($unchanged.Changes.Count -or -not $unchanged.Coverage.Count) {throw 'Identical evidence did not match.'}
    $minimal=[pscustomobject]@{ReportMetadata=@{ComputerName='ALPHA'};Endpoint=@{ASR=@()}}
    $partial=Get-DefenderConfigurationReview $left $minimal
    if ($partial.Changes.Count -ne 1 -or $partial.Changes[0].Area -ne 'ASR') {throw 'Uncollected sections created false differences.'}
    if (@($partial.Coverage|Where-Object Status -eq 'Baseline only').Count -lt 3) {throw 'Coverage omission lost.'}
    foreach ($s in 'Partial','Not reported','Length mismatch') {
        $right.Endpoint.ASRReview.ExceptionState=$s
        if (@((Get-DefenderConfigurationReview $left $right).Changes|Where-Object Area -eq 'Rule exceptions').Count) { throw 'Unpaired ASR data created false removals.' }
    }
    $right.Endpoint.ASRReview.ExceptionState='Aligned'
    if (((Get-DefenderConfigurationReview $left $right).Changes|Where-Object Area -eq 'Rule exceptions').State -ne 'Baseline only') {throw 'Reported empty rule list was ignored.'}
    foreach ($src in 'none','CAB-MPLog','Unknown','hidden','') {
        $right.ExclusionDiscovery.Source=$src
        if ($null -ne (Get-ComparableExclusions $right Paths)) { throw "Unverified exclusions accepted for $src" }
    }
    $right.ExclusionDiscovery.Source='Get-MpPreference'
    $right.ExclusionDiscovery.Paths=@('Test',$null)
    if ($null -ne (Get-ComparableExclusions $right Paths)) { throw 'Skipped unreadable path.' }
    $right.ExclusionDiscovery.Paths=@('Test')
    $right.ReportMetadata|Add-Member NoteProperty Redacted $true
    if ($null -ne (Get-ComparableExclusions $right Paths)) { throw 'Cannot compare aliases.' }
    $minimal.ReportMetadata.Redacted=$true
    if ((Get-DefenderConfigurationReview $left $minimal).Changes.Count) {throw 'Cannot compare aliases.'}
} $pair[0] $pair[1]
$target=Join-Path $OutputRoot 'configuration-saved.html'
[IO.File]::Copy([IO.Path]::ChangeExtension($path,'html'),$target,$true)
Export-MsDefenderDashboard -ReportPath $before,$after -OutputPath (Join-Path $OutputRoot 'configuration-pair.html') -Force|Out-Null
# Preserve category coverage even when another registry key had entries.
$sampleData=& (Get-Module MSDefender) {
    $base='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\'
    $paths=$base+'Paths'
    $processes=$base+'Processes'
    $lines=@($paths,'   C:\Example REG_DWORD 0x0',$processes,'   Example.exe REG_DWORD 0x0')
    $a=Get-DefenderCabExclusions ($lines -join [Environment]::NewLine)
    $b=Get-DefenderCabExclusions ($lines[0..1] -join [Environment]::NewLine)
    $empty=Get-DefenderCabExclusions ($lines[0..2] -join [Environment]::NewLine)
    $broken=Get-DefenderCabExclusions (($lines[0..2]+@('unreadable value')) -join [Environment]::NewLine)
    $prefs=@{ExclusionIpAddress=@('192.0.2.2')}
    $left=Get-DefenderExclusionDiscovery 'CAB-MpRegistry.txt' $a $prefs $a.Sections
    $partial=Get-DefenderExclusionDiscovery 'CAB-MpRegistry.txt' $b $prefs $b.Sections
    $seenEmpty=Get-DefenderExclusionDiscovery 'CAB-MpRegistry.txt' $empty $prefs $empty.Sections
    $unreadable=Get-DefenderExclusionDiscovery 'CAB-MpRegistry.txt' $broken $prefs $broken.Sections
    if ($left.ListSources.IpAddresses -ne 'Get-MpPreference' -or $left.ListSources.Processes -notmatch 'Local registry') {throw 'Expected independent list sources.'}
    if ($partial.ListSources.Processes -or $unreadable.ListSources.Processes -or -not $seenEmpty.ListSources.Processes) {throw 'Missing, unreadable and empty registry sections must be distinct.'}
    $ip=Get-DefenderExclusionDiscovery 'none' @{} $prefs $null
    if ((Get-ComparableExclusions @{ExclusionDiscovery=$ip} IpAddresses).Count -ne 1) {throw 'IP entries depend only on the preference source.'}
    $legacy=@{ExclusionDiscovery=@{Source='CAB-MpRegistry.txt';Paths=@('Test');Processes=@();IpAddresses=@()}}
    if ($null -ne (Get-ComparableExclusions $legacy Processes) -or $null -ne (Get-ComparableExclusions $legacy IpAddresses)) { throw 'Legacy CAB does not prove empty coverage.' }
    $left,$partial,$seenEmpty
}
$sampleFiles=@(foreach ($i in 0..2) {
    $sample=[ordered]@{
        ReportMetadata=@{Kind='Audit';Demo=$true;ComputerName='Sample';GeneratedAt='2026-03-05 10:11:12'}
        PerformanceImpactTable=@()
        ExclusionDiscovery=$sampleData[$i]
    }
    if ($i -eq 0) {
        $sample.ExclusionSuggestions=@(@{Type='Extension';Value='example'})
        $sample.SuppressedCandidates=@(@{Type='Extension';Value='suppressed'})
        $sample.TopScanContexts=@(@{TargetPath='D:\sample\request.example';ProcessPath='test.exe';ScanType='Real-time'})
    } elseif ($i -eq 2) {
        $sample.ExclusionSuggestions=@()
        $sample.SuppressedCandidates=@()
        $sample.TopScanContexts=@()
    }
    $file=Join-Path $runDir "registry-$i.json"
    [IO.File]::WriteAllText($file,($sample|ConvertTo-Json -Depth 10))
    $file
})
foreach ($i in 1,2) {
    $out=Join-Path $runDir "pair-$i"
    & (Join-Path $PSScriptRoot '../defender-compare.ps1') -BaselineReport $sampleFiles[0] -CurrentReport $sampleFiles[$i] -OutputPath $out -NoOpenReport 6>$null
    $deltaPath=(Get-ChildItem -LiteralPath $out -Filter '*.json').FullName
    $delta=Get-Content -LiteralPath $deltaPath -Raw -Encoding UTF8|ConvertFrom-Json
    $status=if ($i -eq 1) {'Baseline only'} else {'Both'}
    foreach ($list in $delta.ExclusionDiscoveryChanges.Processes,$delta.RecommendationChanges,$delta.SuppressedCandidateChanges,$delta.ScanContextChanges) {
        Confirm-Difference ($list.Coverage -eq $status -and $list.Removed.Count -eq ($i-1)) 'compare only a shared list'
    }
    Confirm-Difference ($delta.ExclusionDiscoveryChanges.Paths.Coverage -eq 'Both' -and $delta.ExclusionDiscoveryChanges.IpAddresses.Coverage -eq 'Both') 'other observed lists stay comparable'
    [IO.File]::Copy([IO.Path]::ChangeExtension($deltaPath,'html'),(Join-Path $OutputRoot "coverage-$i.html"),$true)
}
Export-MsDefenderDashboard -ReportPath $sampleFiles[0],$sampleFiles[1] -OutputPath (Join-Path $OutputRoot 'coverage-browser.html') -Force | Out-Null
Write-Host "[PASS] $($checks.Count) structured configuration, attribution scope and evidence coverage checks."
